package relay

import (
	"bytes"
	"io"
	"sync"
)

// stream is one virtual stream over the framed socketpair, on either end.
// Its id is the real transport stream id.
type stream struct {
	id uint64
	fw *frameWriter

	mu         sync.Mutex
	cond       *sync.Cond
	buf        bytes.Buffer
	peerFin    bool // the peer sent fin or reset: reads end once buf drains
	reset      bool // the stream is finished: reads and writes fail at once
	localFin   bool // this side sent fin
	localReset bool // this side sent reset
}

func newStream(id uint64, fw *frameWriter) *stream {
	s := &stream{id: id, fw: fw}
	s.cond = sync.NewCond(&s.mu)
	return s
}

// deliver appends received bytes, pausing the caller (the frame reader)
// while the buffer is over the limit so back pressure reaches the peer.
func (s *stream) deliver(p []byte) {
	s.mu.Lock()
	for s.buf.Len() >= StreamBufferLimit && !s.reset {
		s.cond.Wait()
	}
	if !s.reset {
		s.buf.Write(p)
		s.cond.Broadcast()
	}
	s.mu.Unlock()
}

// peerClosed marks the read side ended (fin) or the whole stream gone
// (reset).
func (s *stream) peerClosed(isReset bool) {
	s.mu.Lock()
	s.peerFin = true
	if isReset {
		s.reset = true
		s.buf.Reset()
	}
	s.cond.Broadcast()
	s.mu.Unlock()
}

// Read implements io.Reader.
func (s *stream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.buf.Len() == 0 {
		if s.reset {
			return 0, io.ErrClosedPipe
		}
		if s.peerFin {
			return 0, io.EOF
		}
		s.cond.Wait()
	}
	n, _ := s.buf.Read(p)
	s.cond.Broadcast() // room for the reader
	return n, nil
}

// Write implements io.Writer.
func (s *stream) Write(p []byte) (int, error) {
	s.mu.Lock()
	bad := s.reset || s.localFin || s.localReset
	s.mu.Unlock()
	if bad {
		return 0, io.ErrClosedPipe
	}
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > MaxFramePayload {
			n = MaxFramePayload
		}
		if err := s.fw.write(s.id, flagData, p[:n]); err != nil {
			return written, err
		}
		p = p[n:]
		written += n
	}
	return written, nil
}

// CloseWrite sends fin.
func (s *stream) CloseWrite() error {
	s.mu.Lock()
	if s.localFin || s.localReset {
		s.mu.Unlock()
		return nil
	}
	s.localFin = true
	s.mu.Unlock()
	return s.fw.write(s.id, flagFin, nil)
}

// Close sends reset and ends the stream locally.
func (s *stream) Close() error {
	s.mu.Lock()
	if s.localReset {
		s.mu.Unlock()
		return nil
	}
	s.localReset = true
	s.reset = true
	s.buf.Reset()
	s.cond.Broadcast()
	s.mu.Unlock()
	return s.fw.write(s.id, flagReset, nil)
}

// fail ends the stream when the whole connection goes.
func (s *stream) fail() {
	s.mu.Lock()
	s.reset = true
	s.peerFin = true
	s.cond.Broadcast()
	s.mu.Unlock()
}

// ID implements transport.Stream.
func (s *stream) ID() uint64 { return s.id }
