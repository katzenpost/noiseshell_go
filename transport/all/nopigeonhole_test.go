//go:build !pigeonhole

package all

import (
	"errors"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/transport"
)

// checkOptional: without the tag, pigeonhole is absent, and naming it says
// which build tag includes it.
func checkOptional(t *testing.T, r transport.Registry) {
	if got := strings.Join(r.Names(), ","); got != "quic,socks,tcp" {
		t.Fatalf("names %s", got)
	}
	_, err := r.Lookup(transport.NamePigeonhole)
	if !errors.Is(err, transport.ErrNotBuilt) || !strings.Contains(err.Error(), "-tags "+transport.TagPigeonhole) {
		t.Fatalf("pigeonhole in a default build: %v", err)
	}
}
