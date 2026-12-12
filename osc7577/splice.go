package osc7577

import (
	"io"
	"sync"
)

// Bytes the stream parser acts on (ECMA-48, as VT500-style terminals
// parse it; 8-bit C1 controls are not recognized, since in UTF-8 those
// bytes are continuation bytes).
const (
	byteBEL = 0x07
	byteCAN = 0x18
	byteSUB = 0x1a
	byteESC = 0x1b
	byteST  = '\\'
	byteCSI = '['

	// Introducers of the string sequences, ended by BEL or ST: OSC, DCS,
	// SOS, PM and APC.
	stringIntroducers = "]PX^_"

	interFirst = 0x20 // intermediate bytes 0x20-0x2f
	interLast  = 0x2f
	finalFirst = 0x30 // escape final bytes 0x30-0x7e
	csiFinal   = 0x40 // control sequence final bytes 0x40-0x7e
	finalLast  = 0x7e

	utf8Cont  = 0x80 // 10xxxxxx
	utf8Lead2 = 0xc0 // 110xxxxx
	utf8Lead3 = 0xe0 // 1110xxxx
	utf8Lead4 = 0xf0 // 11110xxx
	utf8Bad   = 0xf8
)

type parseState int

const (
	stGround    parseState = iota
	stEsc                  // after ESC
	stEscInter             // ESC and intermediates
	stCSI                  // ESC [
	stString               // OSC, DCS, SOS, PM, APC body
	stStringEsc            // ESC inside a string: ST, or a new sequence
)

// Splicer is a writer that can insert a sequence of its own between the
// sequences of the stream written through it, never inside one: a report
// sent while the remote side's output is in the middle of an escape
// sequence or a UTF-8 character waits until that ends. It is safe for
// concurrent use.
type Splicer struct {
	mu      sync.Mutex
	w       io.Writer
	state   parseState
	utf8    int // continuation bytes still due
	pending string
}

// NewSplicer wraps w.
func NewSplicer(w io.Writer) *Splicer { return &Splicer{w: w} }

// Write passes p on, sending a waiting sequence at the first point in p
// where the stream is between sequences.
func (s *Splicer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == "" {
		n, err := s.w.Write(p)
		s.stepAll(p[:n])
		return n, err
	}
	cut := len(p)
	for i, b := range p {
		s.step(b)
		if s.atGround() {
			cut = i + 1
			break
		}
	}
	n, err := s.w.Write(p[:cut])
	if err != nil || n < cut {
		return n, err
	}
	s.flushLocked()
	m, err := s.w.Write(p[cut:])
	s.stepAll(p[cut : cut+m])
	return n + m, err
}

func (s *Splicer) stepAll(p []byte) {
	for _, b := range p {
		s.step(b)
	}
}

func (s *Splicer) atGround() bool { return s.state == stGround && s.utf8 == 0 }

// Splice sends seq now if the stream is between sequences, or after the
// write that ends the current one. A later Splice replaces a waiting one.
func (s *Splicer) Splice(seq string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = seq
	s.flushLocked()
}

func (s *Splicer) flushLocked() {
	if s.pending == "" || !s.atGround() {
		return
	}
	io.WriteString(s.w, s.pending)
	s.pending = ""
}

func (s *Splicer) step(b byte) {
	if s.utf8 > 0 {
		if b&0xc0 == utf8Cont {
			s.utf8--
			return
		}
		s.utf8 = 0 // malformed: the terminal resynchronizes on this byte
	}
	switch {
	case b == byteCAN || b == byteSUB:
		s.state = stGround
		return
	case b == byteESC:
		if s.state == stString {
			s.state = stStringEsc
		} else {
			s.state = stEsc
		}
		return
	}
	switch s.state {
	case stGround:
		switch {
		case b >= utf8Bad:
		case b >= utf8Lead4:
			s.utf8 = 3
		case b >= utf8Lead3:
			s.utf8 = 2
		case b >= utf8Lead2:
			s.utf8 = 1
		}
	case stEsc, stStringEsc:
		switch {
		case s.state == stStringEsc && b == byteST:
			s.state = stGround
		case b == byteCSI:
			s.state = stCSI
		case indexByte(stringIntroducers, b):
			s.state = stString
		case b >= interFirst && b <= interLast:
			s.state = stEscInter
		default:
			s.state = stGround
		}
	case stEscInter:
		if b >= finalFirst && b <= finalLast {
			s.state = stGround
		} else if b < interFirst || b > interLast {
			s.state = stGround
		}
	case stCSI:
		if b >= csiFinal && b <= finalLast {
			s.state = stGround
		}
	case stString:
		if b == byteBEL {
			s.state = stGround
		}
	}
}

func indexByte(set string, b byte) bool {
	for i := 0; i < len(set); i++ {
		if set[i] == b {
			return true
		}
	}
	return false
}
