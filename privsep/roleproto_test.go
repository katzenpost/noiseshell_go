package privsep

import (
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/katzenpost/noiseshell_go/privsep/ipc"
)

// A listener's idle_timeout reaches the transport role, which builds the
// transport from the spec.
func TestListenerSpecCarriesIdleTimeout(t *testing.T) {
	in := ListenerSpec{FD: NoFD, Transport: "quic", Listen: "127.0.0.1:7447", IdleTimeout: 7 * 24 * time.Hour}
	b, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out ListenerSpec
	if err := ipc.Decode(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.IdleTimeout != in.IdleTimeout {
		t.Fatalf("idle timeout %v after the round trip, want %v", out.IdleTimeout, in.IdleTimeout)
	}
}
