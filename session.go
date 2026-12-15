package h2tunnel

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// =========================================
// session.go — server-side session table + resume scheduling
//
// Each resume-mode tunnel session corresponds to a bidirectional byte
// stream between the server and targetConn, kept across HTTP stream
// rebuilds:
//   - targetConn: long-lived connection to the target service (SSH etc.),
//     not closed when the HTTP stream drops
//   - downlink ring buffer: bytes read from targetConn are framed and
//     dual-written: 1) to the current active HTTP stream (if any),
//     2) to the ring buffer. When the stream dies only 1) stops, 2)
//     continues; a new stream resuming replays the gap from the ring
//   - uplink: HTTP body yields seq frames, committed to targetConn in seq
//     order; the client includes the downlink seq it received in the
//     resume request and the server replies with the uplink seq already
//     received. Resume bound: the server received uplink X, so the client
//     must continue at X (never earlier).
// =========================================

const (
	// sessionIdleTimeout is the max retention without an active stream. It must
	// outlive heartbeatMax, the longest heartbeat a client may configure, because
	// the data-plane KEEPALIVE *is* the heartbeat: nothing else touches the
	// session while it is idle. A session reaped before the next heartbeat
	// arrives is torn down while the client still believes it is alive, and the
	// next request then opens a fresh session instead of attaching to the
	// surviving one. heartbeatMax is clamped at 5min, so one extra minute leaves
	// room for a heartbeat delayed by the link.
	sessionIdleTimeout = heartbeatMax + time.Minute
	sessionCleanupTick = 10 * time.Second
)

// Uplink write batching (stream mode). The client's pump delivers 32KiB frames;
// writing each one to the target is one syscall per frame. Frames are batched
// under writeMu and flushed at whichever comes first:
//   - uplinkFlushTargetBytes buffered (≈4 bulk frames per syscall),
//   - uplinkFlushDelay since the first pending byte, enforced by a timer armed
//     per batch plus a per-frame expiry check (the timer is what covers a
//     request that ENDS mid-batch: no further frame ever arrives to run the
//     check, and the tail would otherwise sit unflushed until the application
//     writes again — fatal for request-response traffic),
//   - the next small (interactive) frame, which also drains the batch ahead of
//     itself to keep target-side ordering.
//
// uplinkRecv only ever counts bytes the target confirmed (see flushUplinkLocked),
// so a resume replayed from the watermark can never duplicate a buffered byte.
const (
	uplinkFlushTargetBytes = 128 << 10
	uplinkFlushDelay       = time.Millisecond
	uplinkSmallFrameBytes  = 8 << 10
)

// warnSessionIdleBelowHeartbeat warns when the effective session retention is
// shorter than heartbeatMax, the longest heartbeat a client may configure. The
// default already clears it, so this only fires for an operator who lowered it
// explicitly.
func warnSessionIdleBelowHeartbeat(lg *slog.Logger, idleTimeout time.Duration) {
	if lg == nil || idleTimeout > heartbeatMax {
		return
	}
	lgWarnf(lg, "⚠️ session idle retention %s is below the maximum client heartbeat %s: any client using a longer heartbeat has its session reaped between heartbeats and resumes a fresh session on the next request. Keep retention above %s, or keep client heartbeats at or below %s", idleTimeout, heartbeatMax, heartbeatMax, idleTimeout)
}

// tunnelSession is a server-side session.
//
// One session table serves two data models at once:
//
//	stream   — ordered byte streams such as TCP / SSH. Cross-stream rebuild
//	           uses seq + ring replay to fill gaps; uplink is checked for
//	           seq continuity (gaps are unrecoverable).
//	datagram — datagrams such as UDP. UDP itself is unordered and lossy, so
//	           per-byte seq replay is meaningless or even harmful (it would
//	           resend already-sent packets); we only keep the targetConn
//	           socket alive across stream rebuilds — no replay.
//
// kind is decided by getXNetwork and written before dialing in
// prepareResumeSession.
type tunnelSession struct {
	id        string
	createdAt time.Time
	table     *sessionTable
	// lastSeen is the last-activity timestamp (unix nano) used by the idle reaper.
	// Stored atomically so the per-packet hot paths (downlinkPump, acceptUplinkSeq)
	// can update it without taking s.mu, and so the reaper can read it lock-free.
	// The previous design wrote a time.Time under s.mu: that both contended on
	// every packet and was a data race (reapIdle read it under t.mu, a different
	// lock than touch()'s s.mu).
	lastSeen atomic.Int64
	datagram bool   // true = UDP datagram mode (no seq replay)
	network  string // "tcp" / "udp" (shown in events and logs)
	events   *serverEventSink
	logger   *slog.Logger // instance logger (from Server options, nil → discard)
	binding  sessionBinding

	mu              sync.Mutex
	targetConn      net.Conn
	targetCloseOnce sync.Once
	// writeMu serializes writes to targetConn so concurrent uplink frames don't
	// interleave bytes on the target stream. It is taken WITHOUT s.mu held: the
	// seq bookkeeping in acceptUplinkSeq happens under s.mu (fast, no I/O), then
	// the actual (potentially blocking) targetConn.Write happens only under
	// writeMu. Committed bytes advance uplinkRecv after each target write. This
	// keeps a slow/blocked target write from stalling the session's
	// control plane (downlink pump, reaper, close) which would otherwise wait on
	// s.mu.
	writeMu sync.Mutex

	// Uplink batch buffer (stream mode only; datagram writes bypass it). Held
	// under writeMu. The 128KiB backing array is allocated lazily on the first
	// bulk frame and reused for the session's lifetime — per-session memory in
	// line with the 256KiB default replay ring, and zero for sessions that only
	// ever send small frames.
	uplinkBuf     []byte
	uplinkFlushAt time.Time
	// uplinkFlushTimer drives the batch tail flush with ONE timer + ONE resident
	// consumer per bulk-sending session, created lazily on the first bulk frame
	// and stopped in close. The old arm-per-batch time.AfterFunc spawned a fresh
	// timer AND a fresh callback goroutine for every 128KiB batch — ≈950/s per
	// session at bulk rates, most of them no-ops against a size-flushed buffer.
	// Guarded by writeMu, like the batch buffer above. uplinkFlushStop is built
	// in the constructor (readable under s.mu in close) and may be nil for
	// white-box fixtures.
	uplinkFlushTimer *time.Timer
	uplinkFlushArmed bool
	uplinkFlushStop  chan struct{}

	// uplinkAccepted is the continuity reference for incoming uplink seqs: the
	// highest accepted frame end, advancing as frames are admitted (before they
	// are written). uplinkRecv is the resume watermark: bytes the target
	// confirmed. Between the two lives the batch buffer (accepted - committed);
	// a failed flush rolls accepted back to recv so the client replays exactly
	// the bytes the target never saw. Both are guarded by s.mu; writes by
	// writeMu.
	uplinkAccepted uint64
	uplinkRecv     uint64

	// downlink: server targetConn → HTTP stream / ring buffer
	downlinkSent uint64 // bytes written to the client, cumulative
	downlinkRing *ringBuffer
	// activeWriter is the downlink writer of the current active stream; nil = no
	// stream. It is an atomic pointer so the per-chunk hot path (writeDownlink)
	// reads it lock-free: s.mu only guards the ring append + seq allocation, and
	// the generation re-read under downlinkMu (reconnects replace the writer)
	// stays lock-free too.
	activeWriter      atomic.Pointer[resumeSessionWriter]
	closed            bool
	pauseDetachedRead bool
	writerChanged     chan struct{}

	// downlinkMu serializes downlink frame writes (replay vs live) so the
	// client sees strictly continuous downlink seq; frameSentSeq records
	// the end already written to the current active stream.
	// Network writes happen under this lock, never holding s.mu — avoids
	// cross-locking with the uplink (T2 split).
	downlinkMu   sync.Mutex
	frameSentSeq uint64

	// uplink: client → targetConn, accumulated in seq order (gaps are
	// unrecoverable). Unused in datagram mode (UDP has no ordering). The
	// uplinkAccepted / uplinkRecv coordinates live with the batch buffer above.

	// frameW / frameR data-plane wrappers: stream mode is nil (uses
	// writeResumeFrame / readResumeFrame + seq checks), datagram mode is
	// non-nil (uses writeUDPPacket / readUDPPacket, or masque's
	// writeUDPCapsule / readUDPCapsule).
	frameW func(io.Writer, []byte) error
	frameR func(io.Reader, []byte) (int, error)
}

// writeDownlink writes one downlink chunk to the active stream + ring.
//
// stream mode: write the active stream + write the ring (for disconnect
// replay), accumulating bytes.
// datagram mode: data is one complete UDP packet (targetConn.Read returns a
//
//	whole packet per call); wrapped into a wire frame by frameW and written
//	to the active stream; the ring is not written (UDP has no replay), so
//	downlinkSent degrades from "byte accumulation" to a mere counter (a
//	non-contiguous coordinate, never used for replay).
//
// With no active stream: stream mode writes the ring and waits for the next
// resume; datagram mode drops the packet (UDP packets arriving during a
// client disconnect have no recoverable meaning, and replaying them would
// corrupt the stream). Returns the bytes written.
//
// Lock order: s.mu only guards state decisions / ring appends / seq
// allocation (pure in-memory work, hold time unrelated to the network);
// network writes happen under downlinkMu — the original implementation held
// s.mu across network writes, which also froze uplink acceptUplinkSeq and
// made both directions cross-lock at full-duplex throughput.
func (s *tunnelSession) writeDownlink(data []byte) (int, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, net.ErrClosed
	}
	writer := s.activeWriter.Load()
	datagram := s.datagram
	if datagram {
		// UDP: wrap into a wire frame and write the active stream; drop with
		// no stream (no replay across streams).
		s.downlinkSent += uint64(len(data))
		s.mu.Unlock()
		if writer == nil {
			return len(data), nil
		}
		s.downlinkMu.Lock()
		// A reconnect can replace the writer while this chunk waits: send on
		// the current generation, never the obsolete stream captured above.
		writer = s.activeWriter.Load()
		if writer == nil {
			s.downlinkMu.Unlock()
			return len(data), nil
		}
		err := s.frameW(writer, data)
		s.downlinkMu.Unlock()
		if err != nil {
			s.clearActiveWriter(writer)
		}
		return len(data), nil
	}
	// stream mode: append to the ring before allocating seq — guarantees
	// every byte with seq < downlinkSent is already in the ring (replay
	// reads never hit a hole). Append is a pure in-memory copy.
	s.downlinkRing.Append(data)
	seq := s.downlinkSent
	s.downlinkSent += uint64(len(data))
	s.mu.Unlock()

	if writer == nil {
		return len(data), nil
	}

	// downlinkMu serializes the frame order of "replay vs live": while the
	// replay holds the lock, live frames from the pump queue behind it; once
	// the replay finishes, frameSentSeq advances to the replay end, and
	// queued frames overlapping the replay window (seq allocated but not yet
	// written — the race window) are skipped, so the seq the client sees
	// stays strictly continuous.
	s.downlinkMu.Lock()
	// A reconnect can replace the writer while this chunk waits behind replay.
	// Send on the current generation, never the obsolete stream captured above.
	writer = s.activeWriter.Load()
	if writer == nil {
		s.downlinkMu.Unlock()
		return len(data), nil
	}
	if seq+uint64(len(data)) <= s.frameSentSeq {
		s.downlinkMu.Unlock()
		return len(data), nil
	}
	originalLen := len(data)
	if seq < s.frameSentSeq {
		data = data[s.frameSentSeq-seq:]
		seq = s.frameSentSeq
	}
	// This chunk's start seq = seq. Write a resume frame (the client's
	// readResumeFrame parses by seq).
	_, err := writer.writeFrame(seq, data)
	if err == nil {
		s.frameSentSeq = seq + uint64(len(data))
	}
	s.downlinkMu.Unlock()
	if err != nil {
		// A dead stream is not fatal: the ring holds the data, the next
		// stream resumes from the downlink seq.
		s.clearActiveWriter(writer)
	}
	return originalLen, nil
}

// lg returns the session table logger (nil-safe).
func (t *sessionTable) lg() *slog.Logger {
	if t.logger != nil {
		return t.logger
	}
	return discardLogger
}

// lg returns the session instance logger (nil-safe, falls back to discard).
func (s *tunnelSession) lg() *slog.Logger {
	if s.logger != nil {
		return s.logger
	}
	return discardLogger
}

// setActiveWriter sets the downlink writer of the current active stream.
func (s *tunnelSession) setActiveWriter(w *resumeSessionWriter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activeWriter.Store(w)
	s.signalWriterChangedLocked()
}

// clearActiveWriter clears it when the stream closes.
func (s *tunnelSession) clearActiveWriter(w *resumeSessionWriter) {
	// CAS so a reconnect that already installed a newer writer is not clobbered
	// by a stale stream dying late; the wake signal only fires on a real swap.
	if s.activeWriter.CompareAndSwap(w, nil) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.signalWriterChangedLocked()
	}
}

func (s *tunnelSession) signalWriterChangedLocked() {
	if !s.pauseDetachedRead {
		return
	}
	if s.writerChanged != nil {
		close(s.writerChanged)
	}
	s.writerChanged = make(chan struct{})
}

func (s *tunnelSession) waitActiveWriter() bool {
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return false
		}
		if s.activeWriter.Load() != nil {
			s.mu.Unlock()
			return true
		}
		if s.writerChanged == nil {
			s.writerChanged = make(chan struct{})
		}
		changed := s.writerChanged
		s.mu.Unlock()
		<-changed
	}
}

// replayDownlink re-sends, from fromSeq, the bytes written into the ring but
// not yet delivered to the client, into the current active writer. Does not
// Append the ring again (avoids duplication). If the ring window was already
// overwritten (fromSeq < windowStart), returns errGap.
//
// The caller MUST hold downlinkMu: sharing that lock with writeDownlink's
// live frames guarantees the client sees strictly continuous downlink seq
// (replay and live frames never interleave). While the lock is held, frames
// whose seq writeDownlink already allocated queue outside the lock, and the
// part overlapping the replay window is skipped via frameSentSeq. On write
// failure, writeDownlink and the caller's defer clean up activeWriter; the
// writer never calls back into the session while holding its own lock.
func (s *tunnelSession) replayDownlinkLocked(w *resumeSessionWriter, fromSeq uint64) error {
	// downlinkSent is written inside writeDownlink's s.mu section; the replay
	// side runs under downlinkMu without s.mu, so it must snapshot first
	// (the lock order is fixed downlinkMu→s.mu, one-way, cycle-free).
	s.mu.Lock()
	target := s.downlinkSent
	s.mu.Unlock()
	if fromSeq >= target {
		return nil
	}
	// A pooled scratch buffer (larger than the old 8KiB stack slice) means fewer
	// ReadAt round-trips per replayed window; it is released when the replay ends.
	tmpPtr := getFrameBuf()
	tmp := *tmpPtr
	defer putFrameBuf(tmpPtr)
	seq := fromSeq
	for seq < target {
		// A concurrent pump may append while replay writes block. Do not read
		// beyond this replay's snapshot and overlap a queued live chunk.
		limit := min(uint64(len(tmp)), target-seq)
		n, err := s.downlinkRing.ReadAt(seq, tmp[:limit])
		if n > 0 {
			if _, wErr := w.writeFrame(seq, tmp[:n]); wErr != nil {
				return wErr
			}
			seq += uint64(n)
		}
		if errors.Is(err, errGap) {
			return errGap
		}
		if err != nil {
			return err
		}
		if n == 0 {
			break
		}
	}
	if s.frameSentSeq < seq {
		s.frameSentSeq = seq
	}
	return nil
}

// attachAndReplay atomically performs "attach the active writer + replay the
// downlink" under downlinkMu. Atomicity is required: if the pump grabs
// downlinkMu between setActiveWriter and the replay, live frames would cut in
// before replay frames and the client would immediately see a seq jump
// (ErrGap). The returned error only reports replay failure (gap / write
// error); attaching the writer always succeeds.
func (s *tunnelSession) attachAndReplay(writer *resumeSessionWriter, fromSeq uint64) error {
	s.downlinkMu.Lock()
	defer s.downlinkMu.Unlock()
	s.setActiveWriter(writer)
	if s.datagram {
		// datagram has no replay (UDP has no seq coordinate system).
		return nil
	}
	return s.replayDownlinkLocked(writer, fromSeq)
}

// uplinkCommitted returns the highest contiguous uplink offset the session has
// written to the target.
//
// WebTransport carries it in the HANDSHAKE-ACK payload rather than in the
// CONNECT response headers: an http.ResponseWriter exists only once, for the
// QUIC session, but the watermark moves on every business stream. A client that
// cached the dial-time value would replay from a stale offset — and once its ring
// has rolled past that offset, ReadAt returns errGap and the reconnect is
// unrecoverable.
// Datagram sessions have no seq coordinate system, so they report nothing.
//
// Any batched-but-unflushed uplink is drained first: the watermark must cover
// every byte already accepted from the client, or the resumed stream would
// replay bytes that are still sitting in the batch buffer and the target would
// receive them twice.
func (s *tunnelSession) uplinkCommitted() (uint64, bool) {
	_ = s.flushPendingUplink()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.datagram {
		return 0, false
	}
	return s.uplinkRecv, true
}

// acceptUplinkSeq accepts one uplink frame's seq+data, checks continuity,
// and — when contiguous — commits it to targetConn and advances uplinkRecv.
// datagram mode: data is an already-decoded UDP packet, committed directly
// with no seq check.
func (s *tunnelSession) acceptUplinkSeq(seq uint64, data []byte) error {
	// Serialize both sequence decisions and their target writes. A concurrent
	// resume can snapshot the committed watermark while the old write blocks.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if s.targetConn == nil {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if s.datagram {
		// No ordering in datagram mode: validate liveness, then write under
		// writeMu (released s.mu first so the socket write can't stall s.mu).
		s.lastSeen.Store(time.Now().UnixNano())
		conn := s.targetConn
		s.mu.Unlock()
		n, err := conn.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		return err
	}
	expected := s.uplinkAccepted
	switch {
	case seq < expected:
		// The client re-sent bytes already received (early in recovery);
		// trim the duplicated head as expected. Bytes in [uplinkRecv,
		// uplinkAccepted) are still batched: the duplicate is skipped, not
		// double-written.
		skip := expected - seq
		if skip >= uint64(len(data)) {
			s.lastSeen.Store(time.Now().UnixNano())
			s.mu.Unlock()
			return nil
		}
		data = data[skip:]
	case seq > expected:
		// The client skipped seq: the gap is unrecoverable.
		s.mu.Unlock()
		return errResumeBadSeq
	}
	// Admit the frame into the accepted coordinate before writing: the next
	// frame chains from it even while this one sits batched. A failed write
	// rolls the accepted coordinate back (writeUplinkConfirmed), so the client
	// replays exactly what the target never confirmed.
	s.uplinkAccepted += uint64(len(data))
	s.lastSeen.Store(time.Now().UnixNano())
	conn := s.targetConn
	s.mu.Unlock()
	return s.appendUplinkLocked(conn, data)
}

// appendUplinkLocked buffers one accepted uplink frame and flushes per the
// batching policy (see the uplinkFlush* constants). Caller must hold writeMu;
// conn is the targetConn snapshot taken under s.mu.
func (s *tunnelSession) appendUplinkLocked(conn net.Conn, data []byte) error {
	if len(data) < uplinkSmallFrameBytes {
		if len(s.uplinkBuf) > 0 {
			// Interactive frame: coalesce whatever is pending ahead of it into
			// the same write so ordering holds and nothing waits.
			s.uplinkBuf = append(s.uplinkBuf, data...)
			return s.flushUplinkLocked(conn)
		}
		return s.writeUplinkConfirmed(conn, data)
	}
	now := time.Now()
	if len(s.uplinkBuf) > 0 && !now.Before(s.uplinkFlushAt) {
		// The batch is older than the latency cap: flush before appending.
		if err := s.flushUplinkLocked(conn); err != nil {
			return err
		}
	} else if len(s.uplinkBuf)+len(data) > uplinkFlushTargetBytes {
		if err := s.flushUplinkLocked(conn); err != nil {
			return err
		}
	}
	if cap(s.uplinkBuf) == 0 {
		s.uplinkBuf = make([]byte, 0, uplinkFlushTargetBytes)
	}
	if len(s.uplinkBuf) == 0 {
		s.uplinkFlushAt = now.Add(uplinkFlushDelay)
		// Arm the tail flush (see the policy comment above): without it a
		// request that ends mid-batch stalls the target until the app writes
		// again. At bulk rates the 128KiB size flush fires long before this
		// timer, so it only ever runs for the sub-target tail.
		s.armUplinkFlushLocked()
	}
	s.uplinkBuf = append(s.uplinkBuf, data...)
	if len(s.uplinkBuf) >= uplinkFlushTargetBytes {
		return s.flushUplinkLocked(conn)
	}
	return nil
}

// writeUplinkConfirmed writes data to the target and keeps the two uplink
// coordinates consistent: uplinkRecv (the resume watermark) advances by the
// confirmed prefix, and uplinkAccepted rolls back the bytes the target did not
// accept, so the client replays exactly what it never confirmed. Caller must
// hold writeMu.
func (s *tunnelSession) writeUplinkConfirmed(conn net.Conn, data []byte) error {
	written := 0
	var err error
	for written < len(data) {
		n, wErr := conn.Write(data[written:])
		if n < 0 || n > len(data)-written {
			err = io.ErrShortWrite
			break
		}
		written += n
		if wErr != nil {
			err = wErr
			break
		}
		if n == 0 {
			err = io.ErrShortWrite
			break
		}
	}
	if written > 0 || err != nil {
		s.mu.Lock()
		if written > 0 {
			s.uplinkRecv += uint64(written)
		}
		if err != nil && written < len(data) {
			s.uplinkAccepted -= uint64(len(data) - written)
		}
		s.mu.Unlock()
		s.lastSeen.Store(time.Now().UnixNano())
	}
	return err
}

// flushUplinkLocked writes the pending batch to the target through
// writeUplinkConfirmed. On error the unwritten tail is dropped: the watermark
// covers only the confirmed prefix, so the client replays the remainder on the
// next stream. Caller must hold writeMu.
func (s *tunnelSession) flushUplinkLocked(conn net.Conn) error {
	if len(s.uplinkBuf) == 0 {
		return nil
	}
	data := s.uplinkBuf
	s.uplinkBuf = s.uplinkBuf[:0]
	return s.writeUplinkConfirmed(conn, data)
}

// armUplinkFlushLocked lazily starts the tail-flush timer + consumer (bulk
// sessions only — interactive-only sessions never touch the batch) and
// schedules the next fire. Caller holds writeMu.
func (s *tunnelSession) armUplinkFlushLocked() {
	if s.uplinkFlushTimer == nil {
		s.uplinkFlushTimer = time.NewTimer(uplinkFlushDelay)
		go s.uplinkFlushLoop(s.uplinkFlushStop)
	}
	if !s.uplinkFlushArmed {
		s.uplinkFlushArmed = true
		s.uplinkFlushTimer.Reset(uplinkFlushDelay)
	}
}

// uplinkFlushLoop consumes the batch tail-flush timer. The invariant: while
// uplinkBuf is non-empty, exactly one timer fire is pending. A fire that lands
// on a non-empty, unexpired batch reschedules the remainder. A nil stop
// (white-box fixture without the constructor-built channel) means the consumer
// runs for the process lifetime, which is what those fixtures want anyway.
func (s *tunnelSession) uplinkFlushLoop(stop <-chan struct{}) {
	defer s.uplinkFlushTimer.Stop()
	for {
		select {
		case <-stop:
			return
		case <-s.uplinkFlushTimer.C:
		}
		s.writeMu.Lock()
		if len(s.uplinkBuf) > 0 {
			if d := time.Until(s.uplinkFlushAt); d <= 0 {
				s.flushExpiredUplinkLocked()
			} else {
				// The fire was consumed before the batch's new deadline: the
				// arm path skipped its Reset, so schedule the remainder here.
				s.uplinkFlushTimer.Reset(d)
			}
		}
		s.uplinkFlushArmed = false
		s.writeMu.Unlock()
	}
}

// flushExpiredUplinkLocked flushes a batch that has outlived uplinkFlushDelay.
// Best effort: bytes that cannot be flushed stay uncommitted and the client
// replays them. Caller holds writeMu — the single consumer never queues behind
// a stalled target write the way the old stacked AfterFunc callbacks did, so
// the TryLock is gone.
func (s *tunnelSession) flushExpiredUplinkLocked() {
	if len(s.uplinkBuf) == 0 || time.Now().Before(s.uplinkFlushAt) {
		return
	}
	s.mu.Lock()
	conn := s.targetConn
	s.mu.Unlock()
	if conn == nil {
		s.uplinkBuf = s.uplinkBuf[:0]
		return
	}
	_ = s.flushUplinkLocked(conn)
}

// closeTargetWrite flushes any pending uplink batch and half-closes the
// target connection's write side (TCP FIN) when the client sends END.
func (s *tunnelSession) closeTargetWrite() {
	_ = s.flushPendingUplink()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	conn := s.targetConn
	closed := s.closed
	s.mu.Unlock()
	if closed || conn == nil {
		return
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// flushPendingUplink drains the batch buffer if one exists. It is a no-op in
// datagram mode and when nothing is buffered. Callers that flush opportunistically
// (before a resume watermark snapshot, on stream teardown) may ignore the error:
// a failed flush leaves those bytes uncommitted, and the client replays them.
func (s *tunnelSession) flushPendingUplink() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if len(s.uplinkBuf) == 0 {
		return nil
	}
	s.mu.Lock()
	conn := s.targetConn
	s.mu.Unlock()
	if conn == nil {
		// Target gone: the batch cannot be delivered; uplinkRecv never counted
		// it, so the client replays it on resume.
		s.uplinkBuf = s.uplinkBuf[:0]
		return net.ErrClosed
	}
	return s.flushUplinkLocked(conn)
}

// sessionTable is the server-side session table (instance-level, owned by a
// Server; embedded libraries do not share tables across Servers).
// maxProbeStreamsPerPrincipal caps concurrent probe/backup streams (the
// X-Resume-Role=backup lanes that never dial and never create a business
// session) per principal, across all of that principal's connections. The
// session caps bound business sessions, not these dial-less keepalive streams;
// without the quota one authenticated principal could park unbounded goroutines
// and 64KB frame buffers for up to 3× its keepalive interval each. 32 is far
// above what any real client holds (its standby lanes plus transient resume
// probes — NewClient caps StandbyConnections at the same number) and far below
// the fan-out a flood would produce.
const maxProbeStreamsPerPrincipal = 32

type sessionTable struct {
	events            *serverEventSink
	logger            *slog.Logger
	padding           paddingPolicy
	mu                sync.Mutex
	sessions          map[string]*tunnelSession
	perPrincipal      map[string]int // active session count per principal (for the per-principal cap)
	probeStreams      map[string]int // concurrent probe/backup streams per principal (their only cap)
	idleTimeout       time.Duration
	maxSessions       int // global cap on concurrent sessions (0 = unlimited)
	maxPerPrincipal   int // per-principal cap (0 = unlimited)
	pending           int // reserved slots, including target dials in progress
	pendingPrincipal  map[string]int
	closed            bool
	pauseDetachedRead bool
}

type sessionBinding struct {
	network     string
	target      string
	principalID string
}

func (b sessionBinding) matches(other sessionBinding) bool {
	return b.network == other.network && b.target == other.target && b.principalID == other.principalID
}

// acquireProbeStream takes one probe-stream slot for the principal; false means
// the quota is exhausted and the stream must be refused. Probe streams bypass
// the session caps entirely (no dial, no business session), so this quota is
// their only per-principal bound.
func (t *sessionTable) acquireProbeStream(principalID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.probeStreams[principalID] >= maxProbeStreamsPerPrincipal {
		return false
	}
	if t.probeStreams == nil {
		t.probeStreams = make(map[string]int)
	}
	t.probeStreams[principalID]++
	return true
}

// releaseProbeStream returns the slot taken by acquireProbeStream; safe to call
// for an unknown principal.
func (t *sessionTable) releaseProbeStream(principalID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if n := t.probeStreams[principalID]; n <= 1 {
		delete(t.probeStreams, principalID)
	} else {
		t.probeStreams[principalID] = n - 1
	}
}

var errSessionIDRequired = errors.New("resume session id is required")

// errSessionIDTooLong is returned for a client-supplied X-Session-ID above
// sessionIDMaxBytes. It is rejected before the ID becomes a map key, so a
// single request cannot park megabytes of key material in the table.
var errSessionIDTooLong = errors.New("resume session id exceeds the maximum length")

// sessionIDMaxBytes bounds the client-supplied X-Session-ID. Generated IDs are
// 32 hex chars, so this leaves room for prefixed IDs without opening the door
// to a header-sized key: net/http allows a 1 MiB header, which would be
// stored verbatim in t.sessions and in every resume of it.
const sessionIDMaxBytes = 128

// validateSessionID applies the same rule everywhere an ID is accepted: the
// handlers call it before the handshake so a bad ID is answered with 400, and
// getOrCreateBound calls it as the last line of defence for library callers.
func validateSessionID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errSessionIDRequired
	}
	if len(id) > sessionIDMaxBytes {
		return errSessionIDTooLong
	}
	return nil
}

// errSessionLimitExceeded is returned when admitting a new resume session would
// exceed the configured global or per-principal cap. It is a server-side
// backpressure signal: the client should back off rather than spin redials.
var errSessionLimitExceeded = errors.New("resume session limit exceeded")

func newSessionID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// getOrCreate looks up the table: resume if it exists, open a new session
// otherwise. dialTarget is the dial function (injectable in tests).
// datagram/frameW/frameR are only used when creating a new session (the
// data-plane wrappers are set when datagram is true).
func (t *sessionTable) getOrCreate(id string, dialTarget func() (net.Conn, error), sizeKB int, datagram bool, frameW func(io.Writer, []byte) error, frameR func(io.Reader, []byte) (int, error)) (*tunnelSession, bool, error) {
	return t.getOrCreateBound(id, sessionBinding{}, dialTarget, sizeKB, datagram, frameW, frameR)
}

func (t *sessionTable) getOrCreateBound(id string, binding sessionBinding, dialTarget func() (net.Conn, error), sizeKB int, datagram bool, frameW func(io.Writer, []byte) error, frameR func(io.Reader, []byte) (int, error)) (*tunnelSession, bool, error) {
	if err := validateSessionID(id); err != nil {
		return nil, false, err
	}
	id = strings.TrimSpace(id)

	// Do not hold the table lock while dialing: a slow/unreachable target must
	// not serialize all unrelated new sessions behind its DialTimeout.
	t.mu.Lock()
	// Enforce the global / per-principal session caps *before* dialing the
	// target: a rejected new session must not waste an upstream connection, and
	// the cap bounds memory under a flood of distinct (never-resumed) session
	// IDs. Resuming an already-present session is unaffected (it does not add one).
	if t.closed {
		t.mu.Unlock()
		return nil, false, net.ErrClosed
	}
	if existing, ok := t.sessions[id]; ok {
		existing.mu.Lock()
		bindingMatches := existing.binding.matches(binding)
		alive := !existing.closed && existing.targetConn != nil
		if !bindingMatches {
			existing.mu.Unlock()
			t.mu.Unlock()
			return nil, false, fmt.Errorf("%w: resume session identity changed", ErrForbidden)
		}
		if alive {
			existing.lastSeen.Store(time.Now().UnixNano())
		}
		existing.mu.Unlock()
		t.mu.Unlock()
		if alive {
			return existing, false, nil
		}
		return nil, false, errors.New("session exists but target is dead")
	}
	if !t.canAdmit(binding.principalID) {
		t.mu.Unlock()
		return nil, false, errSessionLimitExceeded
	}
	if t.pendingPrincipal == nil {
		t.pendingPrincipal = make(map[string]int)
	}
	t.pending++
	t.pendingPrincipal[binding.principalID]++
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.pending--
		t.pendingPrincipal[binding.principalID]--
		if t.pendingPrincipal[binding.principalID] == 0 {
			delete(t.pendingPrincipal, binding.principalID)
		}
		t.mu.Unlock()
	}()

	tconn, err := dialTarget()
	if err != nil {
		return nil, false, err
	}
	s := &tunnelSession{
		pauseDetachedRead: t.pauseDetachedRead && !datagram,
		logger:            t.logger,
		id:                id,
		table:             t,
		createdAt:         time.Now(),
		network:           binding.network,
		events:            t.events,
		targetConn:        tconn,
		datagram:          datagram,
		binding:           binding,
		frameW:            frameW,
		frameR:            frameR,
		uplinkFlushStop:   make(chan struct{}),
	}
	if !datagram {
		s.downlinkRing = newRingBuffer(sizeKB)
	}
	s.lastSeen.Store(time.Now().UnixNano())

	// A competing request may have installed the same ID while this one dialed.
	// Keep the established session and close the losing connection immediately.
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = tconn.Close()
		return nil, false, net.ErrClosed
	}
	if existing, ok := t.sessions[id]; ok {
		existing.mu.Lock()
		bindingMatches := existing.binding.matches(binding)
		alive := !existing.closed && existing.targetConn != nil
		if !bindingMatches {
			existing.mu.Unlock()
			t.mu.Unlock()
			_ = tconn.Close()
			return nil, false, fmt.Errorf("%w: resume session identity changed", ErrForbidden)
		}
		if alive {
			existing.lastSeen.Store(time.Now().UnixNano())
		}
		existing.mu.Unlock()
		t.mu.Unlock()
		_ = tconn.Close()
		if alive {
			return existing, false, nil
		}
		return nil, false, errors.New("session exists but target is dead")
	}
	if t.perPrincipal == nil {
		t.perPrincipal = make(map[string]int)
	}
	t.sessions[id] = s
	t.perPrincipal[binding.principalID]++
	t.mu.Unlock()

	go s.downlinkPump()
	return s, true, nil
}

// canAdmit reports whether a new session for principalID may be admitted under
// the configured global and per-principal caps. Caller must hold t.mu.
func (t *sessionTable) canAdmit(principalID string) bool {
	if t.maxSessions > 0 && len(t.sessions)+t.pending >= t.maxSessions {
		return false
	}
	if t.maxPerPrincipal > 0 && t.perPrincipal[principalID]+t.pendingPrincipal[principalID] >= t.maxPerPrincipal {
		return false
	}
	return true
}

// deleteSessionLocked removes a session from the table and keeps the
// per-principal counter in sync. Caller must hold t.mu.
func (t *sessionTable) deleteSessionLocked(id string) (*tunnelSession, bool) {
	s, ok := t.sessions[id]
	if !ok {
		return nil, false
	}
	delete(t.sessions, id)
	if t.perPrincipal != nil {
		t.perPrincipal[s.binding.principalID]--
		if t.perPrincipal[s.binding.principalID] <= 0 {
			delete(t.perPrincipal, s.binding.principalID)
		}
	}
	return s, true
}

// remove clears a session explicitly (ended or timed out).
func (t *sessionTable) remove(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.deleteSessionLocked(id)
}

// reapIdle periodically reaps sessions that exceeded the idle timeout
// (default: 60s without an active stream).
func (t *sessionTable) reapIdle() {
	t.mu.Lock()
	now := time.Now()
	idleTimeout := t.idleTimeout
	if idleTimeout <= 0 {
		idleTimeout = sessionIdleTimeout
	}
	var toRemove []string
	for id, s := range t.sessions {
		s.mu.Lock()
		dead := s.closed || s.targetConn == nil
		s.mu.Unlock()
		idle := now.Sub(time.Unix(0, s.lastSeen.Load()))
		if dead || idle > idleTimeout {
			toRemove = append(toRemove, id)
		}
	}
	t.mu.Unlock()
	for _, id := range toRemove {
		if s := t.removeLocked(id); s != nil {
			s.close()
		}
	}
}

func (t *sessionTable) removeLocked(id string) *tunnelSession {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, _ := t.deleteSessionLocked(id)
	return s
}

func (t *sessionTable) removeIfSame(s *tunnelSession) {
	if t == nil || s == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sessions[s.id] == s {
		t.deleteSessionLocked(s.id)
	}
}

// close closes targetConn, marks the session closed, and removes it from the
// table so capacity is reclaimed immediately rather than waiting for reapIdle.
func (s *tunnelSession) close() {
	s.mu.Lock()
	justClosed := false
	if !s.closed {
		s.closed = true
		justClosed = true
		s.signalWriterChangedLocked()
		// Stop the tail-flush consumer: production sessions always carry the
		// constructor-built channel; white-box fixtures may not have one.
		if s.uplinkFlushStop != nil {
			close(s.uplinkFlushStop)
		}
	}
	table := s.table
	events := s.events
	id := s.id
	network := s.network
	target := s.binding.target
	principal := s.binding.principalID
	s.targetCloseOnce.Do(func() {
		if s.targetConn != nil {
			_ = s.targetConn.Close()
		}
	})
	s.mu.Unlock()
	if justClosed {
		if table != nil {
			table.removeIfSame(s)
		}
		if events != nil {
			events.dispatch(ServerEvent{
				Kind:      ServerEventSessionClosed,
				SessionID: id,
				Target:    target,
				Network:   Network(network),
				Principal: Principal{ID: principal},
			})
		}
	}
}

// touch records last activity (lock-free: uses an atomic timestamp so the
// per-packet hot paths don't contend on s.mu).
func (s *tunnelSession) touch() {
	s.lastSeen.Store(time.Now().UnixNano())
}

// downlinkPump is the background pump: it reads from targetConn and writes
// into the session buffer (+ active stream). It runs independently of any
// HTTP request goroutine and keeps working across stream rebuilds —
// targetConn is read continuously, data keeps going into the ring, and the
// next stream resumes from seq.
func (s *tunnelSession) downlinkPump() {
	pool := &tcpBufPool
	if s.datagram {
		pool = &udpBufPool
	}
	bufPtr := pool.Get().(*[]byte)
	buf := *bufPtr
	defer pool.Put(bufPtr)
	defer s.close()

	// Give targetConn a 5-minute read deadline backstop. Idle retention is a
	// separate mechanism driven by heartbeat activity, so a continuously-reading
	// session still needs a live deadline to notice a target that went silent —
	// but we only refresh it as it approaches expiry rather than paying a
	// SetReadDeadline syscall on every packet.
	readDeadline := time.Now().Add(5 * time.Minute)
	_ = s.targetConn.SetReadDeadline(readDeadline)
	for {
		// Datagram reads preserve one complete UDP message. Stream shaping is
		// centralized in resumeSessionWriter, so live and replayed bytes follow
		// the same record policy without increasing target read syscalls.
		if s.pauseDetachedRead && !s.waitActiveWriter() {
			return
		}
		// waitActiveWriter blocks, so the backstop can have expired while the pump
		// was parked waiting for a writer to attach. Resuming without a refresh
		// made the next Read fail with i/o timeout and tore down the session —
		// the very session the pause exists to protect.
		if time.Until(readDeadline) < time.Minute {
			readDeadline = time.Now().Add(5 * time.Minute)
			_ = s.targetConn.SetReadDeadline(readDeadline)
		}
		n, err := s.targetConn.Read(buf)
		if n > 0 {
			s.writeDownlink(buf[:n])
			s.touch()
			if time.Until(readDeadline) < time.Minute {
				readDeadline = time.Now().Add(5 * time.Minute)
				_ = s.targetConn.SetReadDeadline(readDeadline)
			}
		}
		if err != nil {
			// targetConn died or timed out: stop the pump.
			// stream mode: on target EOF send an END frame to the active
			// stream, telling the client the session ended.
			// datagram mode: no END (the client's frameR only parses UDP
			// datagrams, an END frame would be parsed as an invalid packet and
			// corrupt the stream); the client reads stream EOF and reconnects.
			if !s.datagram {
				writer := s.activeWriter.Load()
				s.mu.Lock()
				closed := s.closed
				s.mu.Unlock()
				if writer != nil && !closed {
					// Try to send END (if the stream is still alive).
					_ = writer.writeEnd()
				}
			}
			return
		}
	}
}

// —— active-stream downlink writer ——
// Only one stream can write the downlink at a time; it is set when a new
// stream is established and cleared when the stream dies (write failure or
// context cancellation).
type resumeSessionWriter struct {
	// w is the active stream's downlink write target. h2/grpc/masque pass an
	// http.ResponseWriter (an io.Writer subset, flusher available); wt passes
	// a webtransport.Stream (its own streaming writer).
	w       io.Writer
	flusher http.Flusher
	mu      sync.Mutex
	closed  bool
	padding paddingPolicy
}

// Write adapts resumeSessionWriter into an io.Writer for the datagram data
// plane's frameW (writeUDPPacket / writeUDPCapsule): UDP packets self-wrap, so
// the raw path is used and no resume frame is added on top. Passing the writer
// directly to frameW (instead of a per-packet adapter) keeps the datagram hot
// path allocation-free.
func (w *resumeSessionWriter) Write(p []byte) (int, error) {
	return w.writeRaw(p)
}

// writeFrame writes one resume frame on the stream (stream-mode downlink)
// and flushes. seq is this chunk's starting offset in the session's downlink
// coordinate space.
func (w *resumeSessionWriter) writeFrame(seq uint64, data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, net.ErrClosed
	}
	n, err := writeResumeDataFrames(w.w, seq, data, w.padding)
	if err != nil {
		w.closed = true
		return n, err
	}
	// Flush a complete input chunk once. Record boundaries and padding are
	// unchanged; small interactive writes still flush immediately.
	if n > 0 && w.flusher != nil {
		w.flusher.Flush()
	}
	return n, nil
}

// writeRaw writes raw bytes on the stream and flushes, without resume
// framing. For the datagram data plane (frameW already wrapped the UDP packet).
func (w *resumeSessionWriter) writeRaw(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, net.ErrClosed
	}
	if err := writeAll(w.w, data); err != nil {
		w.closed = true
		return 0, err
	}
	if w.flusher != nil {
		w.flusher.Flush()
	}
	return len(data), nil
}

// writeEnd writes an END control frame on the stream.
func (w *resumeSessionWriter) writeEnd() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return net.ErrClosed
	}
	if err := writeResumeEndFrame(w.w, w.padding); err != nil {
		w.closed = true
		return err
	}
	if w.flusher != nil {
		w.flusher.Flush()
	}
	return nil
}

// writeControl writes one control frame (HANDSHAKE-ACK / KEEPALIVE-ACK etc.)
// on the stream and flushes. Used by the server handshake and backup-link
// liveness replies.
func (w *resumeSessionWriter) writeControl(typ byte, data []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return net.ErrClosed
	}
	if err := writeFrame(w.w, typ, 0, data, w.padding.paddingFor(resumeHeaderLen+len(data))); err != nil {
		w.closed = true
		return err
	}
	if w.flusher != nil {
		w.flusher.Flush()
	}
	return nil
}

// close marks the underlying HTTP handler as returned and forbids further
// writes (avoids the "Write called after Handler finished" panic). Called
// from the handler's defer.
func (w *resumeSessionWriter) close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
}

// —— server handler entry point ——
//
// Called by server.go in routeTunnelRequest when X-Tunnel-Proto: resume/2 is
// seen. Returns (session, isNew, error); isNew=true means a new session, a
// non-nil error means the dial failed. Parameters:
//   - r: the request (carries X-Session-ID, possibly X-Resume-Downlink, X-Network)
//   - dialTarget: the function dialing the target service
//   - sessionWindowKB: the window capacity the server keeps for downlink replay
//
// In datagram mode (X-Network=udp) the data-plane wrappers are chosen from
// request headers:
//   - Protocol: connect-udp (MASQUE-UDP) → writeUDPCapsule / readUDPCapsule
//   - otherwise (H2/H3/gRPC UDP streams) → writeUDPPacket / readUDPPacket
//
// The caller owns the follow-up: 1) write X-Resume-Uplink in the response
// 2) enter the frame loop reading the uplink 3) tell the downlink pump to
// bind the active writer.
func (t *sessionTable) prepareResumeSession(r *http.Request, dialTarget func() (net.Conn, error), sessionWindowKB int) (*tunnelSession, bool, error) {
	id := r.Header.Get("X-Session-ID")
	network := getXNetwork(r)
	datagram := network == "udp"
	var frameW func(io.Writer, []byte) error
	var frameR func(io.Reader, []byte) (int, error)
	if datagram {
		padding := t.padding
		if masqueConnectProtocol(r) == protocolConnectUDP {
			frameW = func(w io.Writer, p []byte) error { return writeUDPCapsule(w, p, padding) }
			frameR = readUDPCapsule
		} else {
			frameW = func(w io.Writer, p []byte) error { return writeUDPPacket(w, p, padding) }
			frameR = readUDPPacket
		}
	}
	state := requestState(r)
	binding := sessionBinding{network: network, target: getXTarget(r), principalID: state.principal.ID}
	return t.getOrCreateBound(id, binding, dialTarget, sessionWindowKB, datagram, frameW, frameR)
}

// parseResumeDownlink parses the downlink bytes the client already received
// from the request header.
func parseResumeDownlink(r *http.Request) uint64 {
	v := r.Header.Get("X-Resume-Downlink")
	if v == "" {
		return 0
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// runReaper is the instance-level session reaper (called on Server start,
// stopped by closing stopCh).
func (t *sessionTable) runReaper(stopCh <-chan struct{}) {
	tick := time.NewTicker(sessionCleanupTick)
	defer tick.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-tick.C:
			t.reapIdle()
		}
	}
}

// len returns the current active session count (snapshot).
func (t *sessionTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.sessions)
}

// closeAll closes every session in the table (called on Server.Close/Shutdown).
func (t *sessionTable) closeAll() {
	t.mu.Lock()
	t.closed = true
	toClose := make([]*tunnelSession, 0, len(t.sessions))
	for _, s := range t.sessions {
		toClose = append(toClose, s)
	}
	t.sessions = make(map[string]*tunnelSession)
	t.perPrincipal = make(map[string]int)
	t.mu.Unlock()
	for _, s := range toClose {
		s.close()
	}
}
