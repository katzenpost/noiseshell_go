package mux

import (
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/transport"
)

func TestSendInterval(t *testing.T) {
	for _, c := range []struct {
		rtt, want time.Duration
	}{
		{0, FlushFloor},
		{time.Millisecond, FlushFloor},
		{100 * time.Millisecond, 50 * time.Millisecond},
		{500 * time.Millisecond, FlushCeilingBase},
		{30 * time.Second, 15 * time.Second},
	} {
		if got := SendInterval(transport.Caps{RTTHint: c.rtt}); got != c.want {
			t.Errorf("rtt %v: got %v want %v", c.rtt, got, c.want)
		}
	}
}

// The control frames flush the coalescer at once; data, stderr, credit
// rekey and echo_ack (phase 5b: it rides with the output) wait for the clock.
func TestFlushesNow(t *testing.T) {
	now := map[frame.Kind]bool{
		frame.KindOpen: true, frame.KindOpenOK: true, frame.KindOpenErr: true,
		frame.KindRequest: true, frame.KindReply: true, frame.KindGlobal: true, frame.KindGlobalReply: true,
		frame.KindEOF: true, frame.KindEOR: true, frame.KindClose: true, frame.KindRefused: true,
		frame.KindPing: true, frame.KindPong: true,
	}
	for k := frame.KindOpen; k <= frame.KindRefused; k++ {
		if got := FlushesNow(k); got != now[k] {
			t.Errorf("FlushesNow(%d) = %v, want %v", k, got, now[k])
		}
	}
}
