package privsep

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/keyfile"
)

const testHostLineScheme = "MLKEM768-X25519"

func writeHostLineFixture(t *testing.T, protoKEM string) *config.Server {
	t.Helper()
	dir := t.TempDir()
	k, err := keyfile.Generate(keyfile.KindKEM, testHostLineScheme, nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := keyfile.Encrypt(k, nil, keyfile.DefaultKDF(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyfile.Save(filepath.Join(dir, "host_key"), f); err != nil {
		t.Fatal(err)
	}
	proto := "[protocol]\nname = 'pq'\nkind = 'pqnoise'\nkem = '" + protoKEM + "'\ncipher = 'ChaChaPoly'\nhash = 'BLAKE2b'\n"
	if err := os.WriteFile(filepath.Join(dir, "pq.toml"), []byte(proto), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.DecodeServer(strings.NewReader("host_key = '" + filepath.Join(dir, "host_key") + "'\n[[listener]]\ntransport = 'tcp'\nlisten = 'tcp:127.0.0.1:7447'\nprotocol = '" + filepath.Join(dir, "pq.toml") + "'\n"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestConfigHostLines(t *testing.T) {
	lines, err := ConfigHostLines(writeHostLineFixture(t, testHostLineScheme))
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 {
		t.Fatalf("lines %v", lines)
	}
	u, err := url.Parse(lines[0])
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.ParseQuery(u.Fragment)
	if u.Host != "127.0.0.1:7447" || !strings.Contains(q.Get(HostLineProto), testHostLineScheme) || q.Get(HostLineKey) == "" {
		t.Errorf("host line %q", lines[0])
	}
}

func TestConfigHostLinesSchemeMismatch(t *testing.T) {
	_, err := ConfigHostLines(writeHostLineFixture(t, "X25519"))
	if !errors.Is(err, ErrSchemeMismatch) {
		t.Fatalf("err %v, want ErrSchemeMismatch", err)
	}
}
