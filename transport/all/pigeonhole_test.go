//go:build pigeonhole

package all

import (
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/transport"
)

// checkOptional: with the tag, pigeonhole is registered, and needs a
// daemon socket and a state directory.
func checkOptional(t *testing.T, r transport.Registry) {
	if got := strings.Join(r.Names(), ","); got != "pigeonhole,quic,socks,tcp" {
		t.Fatalf("names %s", got)
	}
	c, err := r.Lookup(transport.NamePigeonhole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c(transport.Options{}); err == nil {
		t.Fatal("pigeonhole constructed without a daemon")
	}
}
