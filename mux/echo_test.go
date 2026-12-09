package mux

import "testing"

func TestEchoMarks(t *testing.T) {
	var e EchoMarks
	e.Data(10)
	e.Mark(3)
	e.Data(5)
	e.Mark(7)
	e.Mark(8) // same position: merged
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
	e.Mark(9)
	if !e.Ready() || e.Limit(1) != 0 || e.Consumed(0) != 9 || e.Ready() {
		t.Fatal("marker at the read position")
	}
	// The list is bounded.
	for i := range 2 * MaxEchoMarks {
		e.Data(1)
		e.Mark(uint64(100 + i))
	}
	if len(e.marks) != MaxEchoMarks {
		t.Fatalf("%d marks", len(e.marks))
	}
	if seq := e.Consumed(2 * MaxEchoMarks); seq != 100+2*MaxEchoMarks-1 {
		t.Fatalf("seq %d", seq)
	}
}
