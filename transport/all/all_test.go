package all

import (
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/transport"
)

// mvp are the transports in every build.
var mvp = []string{transport.NameQUIC, transport.NameSOCKS, transport.NameTCP}

func TestRegistry(t *testing.T) {
	r := Registry()
	for _, n := range mvp {
		c, err := r.Lookup(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c(transport.Options{Proxy: "socks5://127.0.0.1:9050"}); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
	if _, err := r.Lookup(transport.DefaultName); err != nil {
		t.Fatalf("default transport %q not registered", transport.DefaultName)
	}
	_, err := r.Lookup("carrier-pigeon")
	if err == nil || !strings.Contains(err.Error(), strings.Join(r.Names(), ", ")) {
		t.Fatalf("unknown name must list valid names, got %v", err)
	}
	checkOptional(t, r)
}
