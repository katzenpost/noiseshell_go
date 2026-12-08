package mux

import (
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/internal/transport"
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
