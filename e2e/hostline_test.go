package e2e

import (
	"net/url"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/transport"
)

// noiseshd host-line prints, from the config alone, the key and protocol
// the running daemon announces (the port differs: the fixture listens on
// port 0).
func TestHostLineCommandMatchesDaemon(t *testing.T) {
	f, cfgPath := setupServer(t, startOptions{transport: transport.NameTCP, proto: pq, noPrivsep: true}, sandboxToml(transport.NameTCP, true))
	f.startDaemon(cfgPath)
	r := f.run(nil, nil, bins.noiseshd, "host-line", "--config", cfgPath)
	if r.code != 0 {
		t.Fatalf("host-line exit %d: %s", r.code, r.stderr)
	}
	lines := strings.Fields(string(r.stdout))
	if len(lines) != 1 {
		t.Fatalf("host-line printed %q", r.stdout)
	}
	got, err := url.Parse(lines[0])
	if err != nil {
		t.Fatal(err)
	}
	want, err := url.Parse(f.hostLine)
	if err != nil {
		t.Fatal(err)
	}
	if got.Fragment != want.Fragment || got.Hostname() != want.Hostname() {
		t.Errorf("host-line %q, daemon announced %q", lines[0], f.hostLine)
	}
}
