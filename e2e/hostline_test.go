package e2e

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/config"
	fpvisual "github.com/katzenpost/noiseshell_go/fingerprint"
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

// TestFingerprintCommand: noiseshd fingerprint shows the host key's
// fingerprint, words and identicon, matching noisesh-keygen's view of the
// same key, without colour when not on a terminal.
func TestFingerprintCommand(t *testing.T) {
	f, cfgPath := setupServer(t, startOptions{transport: transport.NameTCP, proto: pq, noPrivsep: true}, sandboxToml(transport.NameTCP, true))
	r := f.run(nil, nil, bins.noiseshd, "fingerprint", "--config", cfgPath)
	if r.code != 0 {
		t.Fatalf("fingerprint exit %d: %s", r.code, r.stderr)
	}
	hostKey := filepath.Join(f.serverHome, config.HostKeyFile)
	kg := keygen(t, f.serverHome, "key", "fingerprint", "--visual", hostKey)
	fp := strings.Fields(kg)[0]
	words, err := fpvisual.Words(fp)
	if err != nil {
		t.Fatal(err)
	}
	out := string(r.stdout)
	for _, want := range []string{fp, "words: " + words, "┌"} {
		if !strings.Contains(out, want) || !strings.Contains(kg, want) {
			t.Fatalf("missing %q:\nnoiseshd:\n%s\nkeygen:\n%s", want, out, kg)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Fatalf("colour escapes off a terminal:\n%q", out)
	}
}
