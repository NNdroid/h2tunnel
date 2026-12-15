package h2tunnel

import (
	"io"
	"sync"
)

const streamPipeCap = 256 << 10

var streamPipeBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, streamPipeCap)
		return &b
	},
}

// streamPipe is a bounded, ring-buffered pipe that replaces io.Pipe on the
// client uplink path. Unlike io.Pipe's synchronous unbuffered rendezvous,
// Write copies into the pooled ring buffer and wakes Read asynchronously,
// eliminating per-chunk goroutine handoff stalls while preserving backpressure
// and io.Pipe's Close/CloseWithError semantics.
type streamPipe struct {
	mu          sync.Mutex
	readCond    sync.Cond
	writeCond   sync.Cond
	bufPtr      *[]byte
	buf         []byte
	head        int
	length      int
	closedRead  bool
	closedWrite bool
	bufReturned bool
	readErr     error
	writeErr    error
}

type streamPipeReader struct{ p *streamPipe }
type streamPipeWriter struct{ p *streamPipe }

func newStreamPipe() (*streamPipeReader, *streamPipeWriter) {
	bufPtr := streamPipeBufPool.Get().(*[]byte)
	p := &streamPipe{
		bufPtr: bufPtr,
		buf:    *bufPtr,
	}
	p.readCond.L = &p.mu
	p.writeCond.L = &p.mu
	return &streamPipeReader{p: p}, &streamPipeWriter{p: p}
}

func (p *streamPipe) releaseBufLocked() {
	if p.closedRead && p.closedWrite && !p.bufReturned && p.bufPtr != nil {
		p.bufReturned = true
		ptr := p.bufPtr
		p.bufPtr = nil
		p.buf = nil
		streamPipeBufPool.Put(ptr)
	}
}

func (p *streamPipe) read(dst []byte) (int, error) {
	p.mu.Lock()
	for p.length == 0 {
		if p.closedRead {
			p.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		if p.closedWrite {
			err := p.readErr
			p.mu.Unlock()
			return 0, err
		}
		p.readCond.Wait()
	}
	if len(dst) == 0 {
		p.mu.Unlock()
		return 0, nil
	}
	n := p.length
	if n > len(dst) {
		n = len(dst)
	}
	first := len(p.buf) - p.head
	if n <= first {
		copy(dst[:n], p.buf[p.head:p.head+n])
	} else {
		copy(dst[:first], p.buf[p.head:])
		copy(dst[first:n], p.buf[:n-first])
	}
	p.head = (p.head + n) % len(p.buf)
	p.length -= n
	p.writeCond.Signal()
	p.mu.Unlock()
	return n, nil
}

func (p *streamPipe) write(src []byte) (int, error) {
	p.mu.Lock()
	if p.closedRead || p.closedWrite {
		err := p.writeErrorLocked()
		p.mu.Unlock()
		return 0, err
	}
	if len(src) == 0 {
		p.mu.Unlock()
		return 0, nil
	}
	written := 0
	capLen := len(p.buf)
	for len(src) > 0 {
		if p.closedRead || p.closedWrite {
			err := p.writeErrorLocked()
			p.mu.Unlock()
			return written, err
		}
		free := capLen - p.length
		if free == 0 {
			p.writeCond.Wait()
			continue
		}
		n := len(src)
		if n > free {
			n = free
		}
		tail := (p.head + p.length) % capLen
		first := capLen - tail
		if n <= first {
			copy(p.buf[tail:tail+n], src[:n])
		} else {
			copy(p.buf[tail:], src[:first])
			copy(p.buf[:n-first], src[first:n])
		}
		p.length += n
		src = src[n:]
		written += n
		p.readCond.Signal()
	}
	p.mu.Unlock()
	return written, nil
}

func (p *streamPipe) writeErrorLocked() error {
	if p.writeErr != nil {
		return p.writeErr
	}
	return io.ErrClosedPipe
}

func (p *streamPipe) closeRead(err error) {
	p.mu.Lock()
	if !p.closedRead {
		p.closedRead = true
		if err != nil {
			p.writeErr = err
		} else {
			p.writeErr = io.ErrClosedPipe
		}
		p.length = 0
		p.releaseBufLocked()
		p.readCond.Broadcast()
		p.writeCond.Broadcast()
	}
	p.mu.Unlock()
}

func (p *streamPipe) closeWrite(err error) {
	if err == nil {
		err = io.EOF
	}
	p.mu.Lock()
	if !p.closedWrite {
		p.closedWrite = true
		p.readErr = err
		p.releaseBufLocked()
		p.readCond.Broadcast()
		p.writeCond.Broadcast()
	}
	p.mu.Unlock()
}

func (r *streamPipeReader) Read(p []byte) (int, error) { return r.p.read(p) }
func (r *streamPipeReader) Close() error               { r.p.closeRead(nil); return nil }
func (r *streamPipeReader) CloseWithError(err error) error {
	r.p.closeRead(err)
	return nil
}

func (w *streamPipeWriter) Write(p []byte) (int, error) { return w.p.write(p) }
func (w *streamPipeWriter) Close() error                { w.p.closeWrite(nil); return nil }
func (w *streamPipeWriter) CloseWithError(err error) error {
	w.p.closeWrite(err)
	return nil
}
