package inbandmux

import (
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/mux/muxtest"
)

// fakeClock is a send clock that moves only when the test advances it, so
// a test of "waits for the clock" or "does not wait for the clock" depends
// on the order of events, not on the machine's speed.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
	armed  chan struct{} // one token per timer armed
}

type fakeTimer struct {
	at   time.Time
	c    chan time.Time
	done bool // fired or stopped
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) NewTimer(d time.Duration) (<-chan time.Time, func() bool) {
	c.mu.Lock()
	t := &fakeTimer{at: c.now.Add(d), c: make(chan time.Time, 1)}
	c.timers = append(c.timers, t)
	c.mu.Unlock()
	c.armed <- struct{}{}
	return t.c, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.done
		t.done = true
		return was
	}
}

// Advance moves the clock on and fires the timers now due.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	for _, t := range c.timers {
		if !t.done && !t.at.After(c.now) {
			t.done = true
			t.c <- c.now
		}
	}
}

// waitArmed waits until the mux has armed a timer (it is then idle in its
// select with a partial record pending).
func (c *fakeClock) waitArmed(t *testing.T) {
	t.Helper()
	select {
	case <-c.armed:
	case <-time.After(muxtest.Timeout):
		t.Fatal("the coalescer never armed its timer")
	}
}

// useFakeClocks gives every mux created during the test its own
// fakeClock; read a mux's with clockOf.
func useFakeClocks(t *testing.T) {
	t.Helper()
	old := newClock
	newClock = func() clock {
		return &fakeClock{now: time.Unix(0, 0), armed: make(chan struct{}, 1024)}
	}
	t.Cleanup(func() { newClock = old })
}

func clockOf(m *Mux) *fakeClock { return m.clock.(*fakeClock) }

// gate holds a pipeConn's record writes: each Write reports at atGate and
// waits for a permit; open lets every write through from then on.
type gate struct {
	permits chan struct{}
	atGate  chan struct{}
	once    sync.Once
}

func (p *pipeConn) closeGate() *gate {
	g := &gate{permits: make(chan struct{}), atGate: make(chan struct{}, 1024)}
	p.gate.Store(g)
	return g
}

func (g *gate) wait() {
	g.atGate <- struct{}{}
	<-g.permits
}

func (g *gate) open() { g.once.Do(func() { close(g.permits) }) }

// waitAt waits until a record write is held at the gate.
func (g *gate) waitAt(t *testing.T) {
	t.Helper()
	select {
	case <-g.atGate:
	case <-time.After(muxtest.Timeout):
		t.Fatal("no record write reached the gate")
	}
}

// eventually polls cond (under no lock of its own) until it holds; the
// deadline only turns a hang into a failure.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(muxtest.Timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}
