package all

import (
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/transport"
)

func TestRegistry(t *testing.T) {
	r := Registry()
	want := []string{transport.NameQUIC, transport.NameSOCKS, transport.NameTCP}
	got := r.Names()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("names %v want %v", got, want)
	}
	for _, n := range want {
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
	if err == nil || !strings.Contains(err.Error(), "quic, socks, tcp") {
		t.Fatalf("unknown name must list valid names, got %v", err)
	}
}
