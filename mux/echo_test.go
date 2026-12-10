package mux

import (
	"math/rand/v2"
	"testing"
)

func TestEchoMarks(t *testing.T) {
	var e EchoMarks
	e.Data(10)
	e.Mark(10, 3)
	e.Data(5)
	e.Mark(15, 7)
	e.Mark(15, 8) // same position: the newer replaces it
	if e.Ready() {
		t.Fatal("ready before reading")
	}
	if n := e.Limit(100); n != 10 {
		t.Fatalf("limit %d, want 10", n)
	}
	if seq := e.Consumed(4); seq != 0 {
		t.Fatalf("seq %d before the marker", seq)
	}
	if seq := e.Consumed(6); seq != 3 {
		t.Fatalf("seq %d at the marker", seq)
	}
	if n := e.Limit(100); n != 5 {
		t.Fatalf("limit %d, want 5", n)
	}
	if seq := e.Consumed(5); seq != 8 {
		t.Fatalf("seq %d, want 8", seq)
	}
	// A marker with nothing after it is ready at once.
	e.Mark(15, 9)
	if !e.Ready() || e.Limit(1) != 0 || e.Consumed(0) != 9 || e.Ready() {
		t.Fatal("marker at the read position")
	}
	// The list is bounded.
	for i := range 2 * MaxEchoMarks {
		e.Data(1)
		e.Mark(e.Received(), uint64(100+i))
	}
	if len(e.marks) != MaxEchoMarks {
		t.Fatalf("%d marks", len(e.marks))
	}
	if seq := e.Consumed(2 * MaxEchoMarks); seq != 100+2*MaxEchoMarks-1 {
		t.Fatalf("seq %d", seq)
	}
}

// TestEchoMarksStale: a duplicate or decreasing sequence is rejected, so
// the acknowledgements a reader sees never go backwards (review item 2;
// before, a stale marker later in the stream was reported after a newer
// one).
func TestEchoMarksStale(t *testing.T) {
	var e EchoMarks
	e.Data(1)
	if !e.Mark(1, 7) {
		t.Fatal("first marker rejected")
	}
	e.Data(1)
	if e.Mark(2, 3) {
		t.Fatal("decreasing sequence accepted")
	}
	if e.Mark(2, 7) {
		t.Fatal("duplicate sequence accepted")
	}
	if a := e.Consumed(1); a != 7 {
		t.Fatalf("ack %d, want 7", a)
	}
	if a := e.Consumed(1); a != 0 {
		t.Fatalf("stale ack %d reported", a)
	}
	// Still rejected once the newest has been consumed.
	if e.Mark(2, 7) || e.Mark(2, 1) {
		t.Fatal("stale marker accepted after consumption")
	}
}

// TestEchoMarksOutOfOrder: markers are merged by stream position, not by
// arrival: one arriving for an earlier position with a newer sequence
// supersedes the later, older ones, and one for a position already read
// is reported at the read position.
func TestEchoMarksOutOfOrder(t *testing.T) {
	var e EchoMarks
	e.Data(30)
	e.Mark(20, 2)
	e.Mark(30, 3)
	e.Mark(10, 5) // earlier position, newer input: both above superseded
	if n := e.Limit(100); n != 10 {
		t.Fatalf("limit %d, want 10", n)
	}
	if a := e.Consumed(10); a != 5 {
		t.Fatalf("ack %d, want 5", a)
	}
	if a := e.Consumed(20); a != 0 {
		t.Fatalf("superseded ack %d reported", a)
	}
	e.Mark(5, 6) // already read past: due now
	if !e.Ready() || e.Consumed(0) != 6 {
		t.Fatal("marker behind the read position")
	}
}

// TestEchoMarksRandom: under any arrival order of positions and
// sequences, reported acks strictly increase, each is reported no
// earlier than its position, and the newest accepted is reported once
// the reader has read past every position.
func TestEchoMarksRandom(t *testing.T) {
	const rounds, ops, span = 500, 40, 8
	r := rand.New(rand.NewPCG(1, 2))
	for range rounds {
		var e EchoMarks
		pos := map[uint64]uint64{} // accepted seq -> position
		var last, newest uint64
		for range ops {
			switch r.IntN(3) {
			case 0:
				e.Data(r.IntN(span))
			case 1:
				at := r.Uint64N(e.Received() + 1)
				seq := r.Uint64N(ops)
				if e.Mark(at, seq) {
					if seq <= newest {
						t.Fatalf("accepted %d after %d", seq, newest)
					}
					newest, pos[seq] = seq, at
				}
			default:
				n := e.Limit(r.IntN(span + 1))
				if uint64(n) > e.received-e.read {
					n = int(e.received - e.read)
				}
				if a := e.Consumed(n); a != 0 {
					if a <= last {
						t.Fatalf("ack %d after %d", a, last)
					}
					if pos[a] > e.read {
						t.Fatalf("ack %d at %d before its position %d", a, e.read, pos[a])
					}
					last = a
				}
			}
		}
		if a := e.Consumed(int(e.received - e.read)); a != 0 {
			last = a
		}
		if newest != 0 && last != newest {
			t.Fatalf("final ack %d, newest %d", last, newest)
		}
	}
}
