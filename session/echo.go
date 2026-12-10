package session

import (
	"io"
	"sync"
	"time"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/mux"
)

// echoAcker emits the echo_ack markers of a pty session that asked for
// them (phase 5b, research/04 part 1, mosh's echo ack): once input bytes
// have been at the terminal for channel.EchoAckDelay, a marker with the
// input's end offset follows the output read so far, so the client knows
// that output already shows their echo, if there is one. Output writes
// and markers are serialised by mu, which is what places the marker.
type echoAcker struct {
	ch    mux.Channel
	delay time.Duration

	mu sync.Mutex // the channel's data writes and markers

	pmu     sync.Mutex
	pending []inputMark // written input, oldest first
	wake    chan struct{}
}

// inputMark is input up to end that reached the terminal at at.
type inputMark struct {
	end uint64
	at  time.Time
}

func newEchoAcker(ch mux.Channel) *echoAcker {
	return &echoAcker{ch: ch, delay: channel.EchoAckDelay, wake: make(chan struct{}, 1)}
}

// Write sends output to the channel, ordered against the markers.
func (a *echoAcker) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ch.Write(p)
}

// copyInput copies the client's data to the terminal, noting each write's
// end offset; it returns when either side ends and then stops run.
func (a *echoAcker) copyInput(dst io.Writer) {
	defer close(a.wake)
	buf := make([]byte, drainBuffer)
	var off uint64
	for {
		n, err := a.ch.Read(buf)
		// The echo clock of a byte starts when the write that took it
		// returns, so a blocking write delays it and a short one marks
		// only what the terminal took; the rest is written again.
		for b := buf[:n]; len(b) > 0; {
			w, werr := dst.Write(b)
			if w > 0 {
				off += uint64(w)
				a.mark(off)
				b = b[w:]
			}
			if werr != nil || w == 0 {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// mark notes that input up to end has reached the terminal now.
func (a *echoAcker) mark(end uint64) {
	a.pmu.Lock()
	a.pending = append(a.pending, inputMark{end: end, at: time.Now()})
	a.pmu.Unlock()
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// run sends the markers until copyInput ends.
func (a *echoAcker) run() {
	var timer <-chan time.Time
	for {
		select {
		case _, ok := <-a.wake:
			if !ok {
				return
			}
		case <-timer:
		}
		timer = nil
		now := time.Now()
		var ack uint64
		a.pmu.Lock()
		for len(a.pending) > 0 && !a.pending[0].at.Add(a.delay).After(now) {
			ack = a.pending[0].end
			a.pending = a.pending[1:]
		}
		if len(a.pending) > 0 {
			timer = time.After(a.pending[0].at.Add(a.delay).Sub(now))
		}
		a.pmu.Unlock()
		if ack > 0 {
			a.mu.Lock()
			err := a.ch.EchoAck(ack)
			a.mu.Unlock()
			if err != nil {
				return
			}
		}
	}
}
