package h2tunnel

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStreamPipeRingWrapAndCloseSemantics(t *testing.T) {
	pr, pw := newStreamPipe()
	// Write and read multiple chunks that wrap past streamPipeCap.
	chunk := bytes.Repeat([]byte{0x5A}, 100<<10)
	errCh := make(chan error, 1)
	go func() {
		for i := 0; i < 6; i++ {
			if _, err := pw.Write(chunk); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- pw.Close()
	}()
	got, err := io.ReadAll(pr)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("writer: %v", wErr)
	}
	if len(got) != 6*len(chunk) {
		t.Fatalf("read %d bytes, want %d", len(got), 6*len(chunk))
	}
	_ = pr.Close()

	// CloseWithError must preserve buffered data first, then return the custom error.
	pr2, pw2 := newStreamPipe()
	sentinel := errors.New("custom pipe error")
	if _, err := pw2.Write([]byte("tail-bytes")); err != nil {
		t.Fatal(err)
	}
	_ = pw2.CloseWithError(sentinel)
	buf := make([]byte, 32)
	n, err := pr2.Read(buf)
	if err != nil || string(buf[:n]) != "tail-bytes" {
		t.Fatalf("expected buffered bytes before error, got %q, %v", buf[:n], err)
	}
	if _, err := pr2.Read(buf); !errors.Is(err, sentinel) {
		t.Fatalf("expected %v after drain, got %v", sentinel, err)
	}
	_ = pr2.Close()

	// Reader close wakes a blocked writer with io.ErrClosedPipe.
	pr3, pw3 := newStreamPipe()
	full := make([]byte, streamPipeCap)
	if _, err := pw3.Write(full); err != nil {
		t.Fatal(err)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, wErr := pw3.Write([]byte("blocked"))
		writeDone <- wErr
	}()
	time.Sleep(20 * time.Millisecond)
	_ = pr3.Close()
	if wErr := <-writeDone; !errors.Is(wErr, io.ErrClosedPipe) {
		t.Fatalf("blocked write after reader close = %v, want io.ErrClosedPipe", wErr)
	}
	_ = pw3.Close()
}

func TestCoalesceBufferedDataFrames(t *testing.T) {
	var wire bytes.Buffer
	policy := paddingPolicy{min: 600, max: 1200}
	want := bytes.Repeat([]byte("coalesce-test-"), 2000)
	if _, err := writeResumeDataFrames(&wire, 0, want, policy); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(&wire, resumeFrameKeepaliveAck, 0, nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := writeResumeDataFrames(&wire, uint64(len(want)), []byte("after-ack"), paddingPolicy{}); err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReaderSize(&wire, 64*1024)
	buf := make([]byte, 64*1024)
	typ, seq, n, err := readFrame(br, buf)
	if err != nil || typ != resumeFrameData || seq != 0 {
		t.Fatalf("first frame: typ=%#x seq=%d err=%v", typ, seq, err)
	}
	n = coalesceBufferedDataFrames(br, buf, seq, n)
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("coalesced %d bytes != %d", n, len(want))
	}
	// Next frame must be the KEEPALIVE-ACK, untouched by coalescing.
	typ, _, _, err = readFrame(br, buf)
	if err != nil || typ != resumeFrameKeepaliveAck {
		t.Fatalf("expected KEEPALIVE-ACK next, got %#x (%v)", typ, err)
	}
	typ, seq, n, err = readFrame(br, buf)
	if err != nil || typ != resumeFrameData || seq != uint64(len(want)) || string(buf[:n]) != "after-ack" {
		t.Fatalf("trailing frame mismatch: typ=%#x seq=%d data=%q err=%v", typ, seq, buf[:n], err)
	}
}

func TestBackupLineImmediateFailureOnStreamBreak(t *testing.T) {
	breakStream := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)
		w.Header().Set("X-Resume-Version", "2")
		w.Header().Set("X-Resume-Ack", "ok")
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
		buf := make([]byte, 4096)
		_, _, _, _ = readFrame(r.Body, buf)
		_ = writeFrame(w, resumeFrameHandshakeAck, 0, nil, 0)
		if flusher != nil {
			flusher.Flush()
		}
		<-breakStream
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	cfg := clientConfig{
		ServerUrl:      srv.URL,
		Path:           "/tunnel",
		TargetAddr:     "echo",
		Insecure:       true,
		Network:        networkTCP,
		SessionWindow:  256,
		HandshakeAckMs: 3000,
		KeepaliveSec:   30, // long keepalive: failure must not wait 3*30s = 90s
	}
	bl := newManagedLine("stream-break", roleBackup, networkTCP, cfg, srv.URL+"/tunnel", newInsecureHTTPClient(), nil, 3)
	aliveCh := make(chan struct{})
	failedCh := make(chan struct{})
	var aliveOnce, failOnce sync.Once
	bl.onStateChange = func() {
		switch bl.State() {
		case backupAlive:
			aliveOnce.Do(func() { close(aliveCh) })
		case backupFailed:
			failOnce.Do(func() { close(failedCh) })
		}
	}
	go bl.Start()
	defer bl.close()

	select {
	case <-aliveCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("backupLine did not reach alive; state=%s", bl.State())
	}
	close(breakStream)
	select {
	case <-failedCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("backupLine did not detect stream break immediately; state=%s", bl.State())
	}
}

func TestBackupLineHandshakeTimeoutBoundsStall(t *testing.T) {
	stalled := make(chan struct{})
	defer close(stalled)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)
		w.Header().Set("X-Resume-Version", "2")
		w.Header().Set("X-Resume-Ack", "ok")
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
		// Stall before sending HANDSHAKE-ACK.
		select {
		case <-stalled:
		case <-r.Context().Done():
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	cfg := clientConfig{
		ServerUrl:      srv.URL,
		Path:           "/tunnel",
		TargetAddr:     "echo",
		Insecure:       true,
		Network:        networkTCP,
		SessionWindow:  256,
		HandshakeAckMs: 150,
		KeepaliveSec:   15,
	}
	bl := newManagedLine("hs-stall", roleBackup, networkTCP, cfg, srv.URL+"/tunnel", newInsecureHTTPClient(), nil, 3)
	start := time.Now()
	bl.Start()
	defer bl.close()

	if bl.State() != backupFailed {
		t.Fatalf("state = %s, want backupFailed", bl.State())
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("handshake stall took %v, expected ~150ms", elapsed)
	}
}

func TestConnManagerFastBackupPromotion(t *testing.T) {
	m := newConnectionManager(connectionPolicy{
		PrimaryCount:         1,
		BackupCount:          1,
		PrimaryDialInterval:  30 * time.Second,
		BackupDialInterval:   15 * time.Second,
		EstablishInterval:    100 * time.Second,
		BackoffMaxMissedAcks: 3,
	}, clientConfig{}, "/tunnel", &http.Client{}, "fast-promote")
	defer m.Close()

	primaryClient := &http.Client{}
	backupClient := &http.Client{}
	p := newManagedLine("p1", roleBackup, "default", clientConfig{}, "/tunnel", primaryClient, nil, 3)
	p.setState(backupAlive)
	b := newManagedLine("b1", roleBackup, "default", clientConfig{}, "/tunnel", backupClient, nil, 3)
	b.setState(backupAlive)

	m.mu.Lock()
	m.primaries["default"] = p
	m.backups = []*backupLine{b}
	m.backupsEstablished = true
	m.mu.Unlock()
	go m.monitor()

	start := time.Now()
	m.FailPrimary("default")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := m.WaitClient(ctx, "default")
	if err != nil {
		t.Fatalf("WaitClient after FailPrimary: %v", err)
	}
	if got != backupClient {
		t.Fatalf("did not promote backup client")
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("promotion took %v, expected event-driven <100ms", elapsed)
	}
}

func TestUDPSessionSwitchesToPromotedClient(t *testing.T) {
	oldRT := &countingRoundTripper{failWith: errors.New("old transport dead")}
	newRT := &countingRoundTripper{
		respFn: func(r *http.Request) *http.Response {
			pr, pw := io.Pipe()
			go func() {
				buf := make([]byte, 4096)
				n, err := readUDPPacket(r.Body, buf)
				if err == nil {
					_ = writeUDPPacket(pw, buf[:n], paddingPolicy{})
				}
				_ = pw.Close()
			}()
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       pr,
				Header:     make(http.Header),
			}
		},
	}
	oldClient := &http.Client{Transport: oldRT}
	newClient := &http.Client{Transport: newRT}

	m := newConnectionManager(connectionPolicy{
		PrimaryCount:         1,
		BackupCount:          1,
		PrimaryDialInterval:  30 * time.Second,
		BackupDialInterval:   15 * time.Second,
		EstablishInterval:    100 * time.Second,
		BackoffMaxMissedAcks: 3,
	}, clientConfig{}, "/tunnel", oldClient, "udp-switch")
	defer m.Close()

	b := newManagedLine("udp-b1", roleBackup, "default", clientConfig{}, "/tunnel", newClient, nil, 3)
	b.setState(backupAlive)
	m.mu.Lock()
	m.primaries["default"] = b
	m.backupsEstablished = true
	m.mu.Unlock()

	delivered := make(chan []byte, 1)
	s := newUDPSession("udp-switch-sess", clientConfig{AutoRedial: true}, "https://example.com/tunnel", oldClient, nil, nil)
	s.mgr = m
	s.deliver = func(p []byte) error {
		delivered <- append([]byte(nil), p...)
		return nil
	}
	go s.run()
	defer s.close()

	s.enqueue([]byte("ping-after-switch"))
	select {
	case got := <-delivered:
		if string(got) != "ping-after-switch" {
			t.Fatalf("got %q, want ping-after-switch", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("udpSession did not switch to promoted backup client")
	}
	if oldRT.calls.Load() != 1 || newRT.calls.Load() < 1 {
		t.Fatalf("unexpected transport calls: old=%d new=%d", oldRT.calls.Load(), newRT.calls.Load())
	}
}

type countingRoundTripper struct {
	calls    atomic.Int64
	failWith error
	respFn   func(*http.Request) *http.Response
}

func (c *countingRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	if c.failWith != nil {
		return nil, c.failWith
	}
	return c.respFn(r), nil
}

func TestSessionCloseReclaimsCapacityAndEmitsClosedEvent(t *testing.T) {
	var closedCount atomic.Int64
	sink := &serverEventSink{}
	sink.set(func(ev ServerEvent) {
		if ev.Kind == ServerEventSessionClosed {
			closedCount.Add(1)
		}
	})
	table := &sessionTable{
		events:          sink,
		sessions:        make(map[string]*tunnelSession),
		perPrincipal:    make(map[string]int),
		maxSessions:     2,
		maxPerPrincipal: 1,
	}
	defer table.closeAll()

	for i := 0; i < 5; i++ {
		a, b := net.Pipe()
		sess, isNew, err := table.getOrCreateBound("sess-"+string(rune('a'+i)), sessionBinding{network: "tcp", target: "t", principalID: "p1"}, func() (net.Conn, error) {
			return a, nil
		}, 1, false, nil, nil)
		if err != nil || !isNew {
			t.Fatalf("iteration %d failed: isNew=%v err=%v", i, isNew, err)
		}
		_ = b.Close()
		sess.close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if closedCount.Load() == 5 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if closedCount.Load() != 5 {
		t.Fatalf("ServerEventSessionClosed count = %d, want 5", closedCount.Load())
	}
	if got := table.len(); got != 0 {
		t.Fatalf("sessionTable len = %d, want 0", got)
	}
}

type halfCloseTarget struct {
	net.Conn
	mu          sync.Mutex
	buf         bytes.Buffer
	writeClosed atomic.Bool
}

func (h *halfCloseTarget) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.buf.Write(p)
}

func (h *halfCloseTarget) Read([]byte) (int, error) { select {} }

func (h *halfCloseTarget) CloseWrite() error {
	h.writeClosed.Store(true)
	return nil
}

func TestServeResumeDataPlaneEndPropagatesHalfClose(t *testing.T) {
	target := &halfCloseTarget{}
	sess := &tunnelSession{
		targetConn:   target,
		downlinkRing: newRingBuffer(1),
	}
	var in bytes.Buffer
	if err := writeResumeFrame(&in, 0, []byte("hello"), 0); err != nil {
		t.Fatal(err)
	}
	if err := writeResumeEndFrame(&in, paddingPolicy{}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	serveResumeDataPlane(sess, &in, &resumeSessionWriter{w: &out}, defaultParams(), 0, "half-close", true, sess.clearActiveWriter)
	if !target.writeClosed.Load() {
		t.Fatal("END frame did not propagate CloseWrite to targetConn")
	}
	target.mu.Lock()
	got := target.buf.String()
	target.mu.Unlock()
	if got != "hello" {
		t.Fatalf("target received %q, want hello", got)
	}
}
