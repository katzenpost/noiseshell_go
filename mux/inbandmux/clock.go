package inbandmux

import "time"

// clock is the send clock's time source: when to flush a partial record.
// Tests substitute a fake one so that "waits for the clock" and "does not
// wait for the clock" are decided by when the test advances it, never by
// how fast the machine is.
type clock interface {
	Now() time.Time
	// NewTimer arms a one-shot timer; stop disarms it.
	NewTimer(d time.Duration) (c <-chan time.Time, stop func() bool)
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) NewTimer(d time.Duration) (<-chan time.Time, func() bool) {
	t := time.NewTimer(d)
	return t.C, t.Stop
}

// newClock is the clock New gives a mux; tests replace it.
var newClock = func() clock { return realClock{} }
