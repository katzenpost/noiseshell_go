package inbandmux

import (
	"bytes"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/mux/muxtest"
	"github.com/katzenpost/noiseshell_go/transport"
)

// The tests in this file run two real muxes over a pipe, with fake send
// clocks that move only when the test advances them and, where a record
// must be held on the wire, a gate on the sender's record writes. Nothing
// is decided by elapsed time: a frame that waited for the clock would
// simply never arrive (the muxtest.Timeout deadlines only turn that hang
// into a failure).

// slowCaps gives a send clock of a second; the fake clocks never reach it
// unless a test advances them.
var slowCaps = transport.Caps{RTTHint: 2 * time.Second}

// replyAll answers every request on ch.
func replyAll(ch mux.Channel) {
	go func() {
		for req := range ch.Requests() {
			req.Reply(true, nil)
		}
	}()
}

// pattern is n bytes that show any reordering.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i * 7)
	}
	return b
}

// readAll reads n bytes from ch in the background.
func readAll(ch mux.Channel, n int) <-chan []byte {
	out := make(chan []byte, 1)
	go func() {
		b := make([]byte, n)
		if _, err := io.ReadFull(ch, b); err != nil {
			b = nil
		}
		out <- b
	}()
	return out
}

func recv(t *testing.T, c <-chan []byte, want []byte, what string) {
	t.Helper()
	select {
	case got := <-c:
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: %d bytes, not the %d sent in order", what, len(got), len(want))
		}
	case <-time.After(muxtest.Timeout):
		t.Fatalf("%s never arrived", what)
	}
}

// TestControlFramesFlushNow: a control frame leaves at once, with the data
// queued before it in the same record, while data alone waits for the
// clock (phase 5a).
func TestControlFramesFlushNow(t *testing.T) {
	useFakeClocks(t)
	ma, mb, ca, _ := pair(t, slowCaps)
	clk := clockOf(ma)
	a, b := muxtest.OpenPair(t, ma, mb, "session") // open and open_ok are control frames
	replyAll(b)
	before := ca.writes.Load()
	if _, err := a.Write([]byte("queued")); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := a.Request(muxtest.Ctx(t), "k", nil); err != nil || !ok {
		t.Fatalf("request on a stopped clock: %v %v", ok, err)
	}
	if n := ca.writes.Load() - before; n != 1 {
		t.Fatalf("data and request left in %d records, want 1", n)
	}
	recv(t, readAll(b, 6), []byte("queued"), "data queued before the request")
	// Data alone waits for the clock: the coalescer arms its timer and
	// sends nothing until the clock reaches it.
	for len(clk.armed) > 0 {
		<-clk.armed
	}
	before = ca.writes.Load()
	a.Write([]byte("later"))
	clk.waitArmed(t)
	if n := ca.writes.Load() - before; n != 0 {
		t.Fatalf("data left in %d records before the clock", n)
	}
	clk.Advance(time.Hour)
	recv(t, readAll(b, 5), []byte("later"), "data after the clock")
}

// TestUrgentDuringFlush: control frames queued while flushRecords is
// writing full records (a bulk transfer) go out in that flush or the one
// the coalescer starts right after it, never on the clock.
func TestUrgentDuringFlush(t *testing.T) {
	useFakeClocks(t)
	ma, mb, ca, _ := pair(t, slowCaps)
	fa, fb := muxtest.OpenPair(t, ma, mb, "file")
	sa, sb := muxtest.OpenPair(t, ma, mb, "session")
	replyAll(sb)
	bulk := pattern(3*ma.recordPlaintext + ma.recordPlaintext/2) // three full records and a partial one
	got := readAll(fb, len(bulk))
	g := ca.closeGate()
	go fa.Write(bulk)
	g.waitAt(t) // flushRecords is writing the first full record
	pinged := make(chan error, 1)
	go func() { pinged <- ma.Ping(muxtest.Ctx(t)) }()
	replied := make(chan error, 1)
	go func() {
		_, _, err := sa.Request(muxtest.Ctx(t), "k", nil)
		replied <- err
	}()
	eventually(t, "ping and request queued", func() bool {
		ma.mu.Lock()
		defer ma.mu.Unlock()
		n := 0
		for _, ch := range ma.hot {
			n += len(ch.outq)
		}
		return len(ma.ctrl) > 0 && n > 0
	})
	g.open()
	for name, c := range map[string]chan error{"ping": pinged, "request": replied} {
		select {
		case err := <-c:
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		case <-time.After(muxtest.Timeout):
			t.Fatalf("%s queued during a flush waited for the clock", name)
		}
	}
	// The partial bulk record left with the urgent flush; all of it
	// arrives in order without the clock.
	recv(t, got, bulk, "bulk")
}

// TestInteractivePriority: a keystroke on the session channel and a ping
// queued while bulk data is on the wire overtake the queued bulk: they
// lead the very next record. Order within each channel holds.
func TestInteractivePriority(t *testing.T) {
	useFakeClocks(t)
	ma, mb, ca, _ := pair(t, slowCaps)
	fa, fb := muxtest.OpenPair(t, ma, mb, "file")
	sa, sb := muxtest.OpenPair(t, ma, mb, "session")
	var (
		recMu   sync.Mutex
		records [][]frame.Frame
	)
	tap := func(items [][]byte) {
		var r []frame.Frame
		for _, b := range items {
			f, err := frame.Unmarshal(b)
			if err != nil {
				t.Error(err)
			}
			r = append(r, f)
		}
		recMu.Lock()
		records = append(records, r)
		recMu.Unlock()
	}
	bulk := pattern(4 * ma.recordPlaintext)
	got := readAll(fb, len(bulk))
	g := ca.closeGate()
	ma.recordTap.Store(&tap)
	go fa.Write(bulk)
	g.waitAt(t) // the first bulk record is on the wire
	if _, err := sa.Write([]byte("k")); err != nil {
		t.Fatal(err)
	}
	pinged := make(chan error, 1)
	go func() { pinged <- ma.Ping(muxtest.Ctx(t)) }()
	eventually(t, "ping queued", func() bool {
		ma.mu.Lock()
		defer ma.mu.Unlock()
		return len(ma.ctrl) > 0
	})
	g.open()
	recv(t, readAll(sb, 1), []byte("k"), "keystroke")
	if err := <-pinged; err != nil {
		t.Fatal(err)
	}
	recv(t, got, bulk, "bulk")
	ma.recordTap.Store(nil)
	recMu.Lock()
	defer recMu.Unlock()
	// records[0] went out before the keystroke was queued; records[1]
	// must start with the ping and then the keystroke.
	if len(records) < 2 {
		t.Fatalf("%d records", len(records))
	}
	r := records[1]
	if _, ok := r[0].(*frame.Ping); !ok {
		t.Fatalf("next record starts with %T, want the ping", r[0])
	}
	if d, ok := r[1].(*frame.Data); !ok || d.Ch != sa.(*channel).peerID || string(d.Bytes) != "k" {
		t.Fatalf("next record's second frame is %T, want the keystroke", r[1])
	}
}

// TestQueueBoundedByWindow: the coalescer's queues hold at most the credit
// window: a writer that outruns the transport is blocked, not buffered
// (output pacing, PLAN 3.4).
func TestQueueBoundedByWindow(t *testing.T) {
	ma, mb, ca, _ := pair(t, transport.Caps{RTTHint: time.Millisecond})
	const window = 256 << 10
	ma.window, mb.window = window, window
	a, b := muxtest.OpenPair(t, ma, mb, "file")
	var maxQueued int // written under ma.mu by the tap
	tap := func(pend int) { maxQueued = max(maxQueued, pend) }
	ma.queuedTap.Store(&tap)
	const total = 4 << 20
	g := ca.closeGate()
	go func() {
		a.Write(make([]byte, total))
		a.CloseWrite()
	}()
	// With the transport held, the writer fills the window and blocks:
	// the queue then holds a window's worth less the record on the wire.
	ach := a.(*channel)
	eventually(t, "writer blocked on the window", func() bool {
		ma.mu.Lock()
		defer ma.mu.Unlock()
		return ach.sendWindow == 0
	})
	g.open()
	n, err := io.Copy(io.Discard, b)
	if err != nil || n != total {
		t.Fatalf("read %d of %d: %v", n, total, err)
	}
	ma.queuedTap.Store(nil)
	ma.mu.Lock()
	peak := maxQueued
	ma.mu.Unlock()
	if bound := window + frame.MaxFrameSize; peak > bound {
		t.Fatalf("queue reached %d bytes, bound %d", peak, bound)
	}
	if peak < window-ma.recordPlaintext {
		t.Fatalf("queue peaked at %d bytes: the window was never filled, so the bound was not exercised", peak)
	}
}
