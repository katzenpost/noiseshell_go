package mux

// EchoMarks places received echo_ack markers in a channel's data stream
// (phase 5b, spec 5.1): an echo_ack says that the data before it already
// shows the effect of the client's input up to its sequence number, so a
// reader must learn of it exactly when it has read that far. Both
// multiplexers keep one per channel, guarded by the channel's lock.
type EchoMarks struct {
	received, read uint64 // data bytes buffered so far, and read so far
	marks          []echoMark
}

type echoMark struct{ at, seq uint64 }

// MaxEchoMarks bounds the markers waiting for the reader; beyond it the
// newest replaces the last one waiting, which only delays that one's
// effect until the reader passes the newer position.
const MaxEchoMarks = 64

// Data records n data bytes appended to the read buffer.
func (e *EchoMarks) Data(n int) { e.received += uint64(n) }

// Mark records an echo_ack received after the data so far.
func (e *EchoMarks) Mark(seq uint64) {
	if k := len(e.marks); k > 0 && (k >= MaxEchoMarks || e.marks[k-1].at == e.received) {
		e.marks[k-1] = echoMark{at: e.received, seq: max(seq, e.marks[k-1].seq)}
		return
	}
	e.marks = append(e.marks, echoMark{at: e.received, seq: seq})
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
		seq = max(seq, e.marks[0].seq)
		e.marks = e.marks[1:]
	}
	if len(e.marks) == 0 {
		e.marks = nil
	}
	return seq
}

// Reset forgets buffered data and markers (the reader stopped reading).
func (e *EchoMarks) Reset() { e.marks, e.read = nil, e.received }
