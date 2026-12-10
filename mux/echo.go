package mux

import "fmt"

// EchoMarks places received echo_ack markers in a channel's data stream
// (phase 5b, spec 5.1): an echo_ack says that the first Out bytes of the
// channel's data already show the effect of the client's input up to
// its sequence number, so a reader must learn of it exactly when it has
// read that far. Both multiplexers keep one per channel, guarded by the
// channel's lock.
//
// Invariants: the markers are ordered by stream position and by input
// sequence, both strictly increasing, and every sequence is above the
// newest one accepted before it, so a reader never sees an
// acknowledgement go backwards.
type EchoMarks struct {
	received, read uint64 // data bytes buffered so far, and read so far
	newest         uint64 // the newest input sequence accepted
	marks          []echoMark
}

type echoMark struct{ at, seq uint64 }

// MaxEchoMarks bounds the markers waiting for the reader; beyond it the
// newest replaces the last one waiting, which only delays that one's
// effect until the reader passes the newer position.
const MaxEchoMarks = 64

// Data records n data bytes appended to the read buffer.
func (e *EchoMarks) Data(n int) { e.received += uint64(n) }

// Received is the number of data bytes buffered so far: the stream
// position an echo_ack arriving now must name (the multiplexers check
// it).
func (e *EchoMarks) Received() uint64 { return e.received }

// Mark records an echo_ack for input up to seq that follows the first at
// bytes of the data stream, and reports whether it was accepted. A
// sequence not above the newest accepted is stale (a duplicate or a
// decrease) and is dropped. The marker is merged by position: one at or
// after at with a smaller sequence is superseded by it, and a position
// the reader has already passed counts as the read position.
func (e *EchoMarks) Mark(at, seq uint64) bool {
	if seq <= e.newest {
		return false
	}
	e.newest = seq
	at = max(at, e.read)
	k := len(e.marks)
	for k > 0 && e.marks[k-1].at >= at {
		k-- // superseded: later in the stream, yet older input
	}
	e.marks = e.marks[:k]
	if k >= MaxEchoMarks {
		e.marks[k-1] = echoMark{at: at, seq: seq}
		return true
	}
	e.marks = append(e.marks, echoMark{at: at, seq: seq})
	return true
}

// Ready reports a marker at the read position, which ReadEchoAck reports
// before any more data.
func (e *EchoMarks) Ready() bool { return len(e.marks) > 0 && e.marks[0].at == e.read }

// Limit caps a read of n bytes at the next marker.
func (e *EchoMarks) Limit(n int) int {
	if len(e.marks) > 0 {
		if room := e.marks[0].at - e.read; room < uint64(n) {
			return int(room)
		}
	}
	return n
}

// Consumed records n bytes read and returns the newest marker passed, or
// 0.
func (e *EchoMarks) Consumed(n int) uint64 {
	e.read += uint64(n)
	var seq uint64
	for len(e.marks) > 0 && e.marks[0].at <= e.read {
		seq = e.marks[0].seq // sequences increase along the list
		e.marks = e.marks[1:]
	}
	if len(e.marks) == 0 {
		e.marks = nil
	}
	return seq
}

// Reset forgets buffered data and markers (the reader stopped reading).
func (e *EchoMarks) Reset() { e.marks, e.read = nil, e.received }

// Arrived places an echo_ack that has just arrived on the channel. A
// channel's frames are ordered, so its position must be the data
// received so far; any other is a protocol violation (spec 5.1).
func (e *EchoMarks) Arrived(out, seq uint64) error {
	if out != e.received {
		return fmt.Errorf("%w: echo_ack at output offset %d after %d data bytes", ErrProtocol, out, e.received)
	}
	e.Mark(out, seq)
	return nil
}
