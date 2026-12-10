package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const listenerOnly = "[[listener]]\ntransport = \"tcp\"\nlisten = \"tcp:127.0.0.1:7447\"\nprotocol = %q\n"

func writeServerConfig(t *testing.T, dir, protocol string) string {
	t.Helper()
	path := filepath.Join(dir, ServerConfigFile)
	if err := os.WriteFile(path, []byte(strings.Replace(listenerOnly, "%q", `"`+protocol+`"`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// A listener names its protocol file; a relative path is taken from the
// directory of noiseshd.toml, not the working directory.
func TestListenerProtocolIsAFile(t *testing.T) {
	dir := t.TempDir()
	s, err := LoadServer(writeServerConfig(t, dir, "pq.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := s.Listeners[0].Protocol, filepath.Join(dir, "pq.toml"); got != want {
		t.Fatalf("relative protocol %q, want %q", got, want)
	}
	s, err = LoadServer(writeServerConfig(t, dir, "/srv/noisesh/pq.toml"))
	if err != nil || s.Listeners[0].Protocol != "/srv/noisesh/pq.toml" {
		t.Fatalf("absolute protocol %+v %v", s, err)
	}
}

func TestListenerProtocolRequired(t *testing.T) {
	_, err := LoadServer(writeServerConfig(t, t.TempDir(), ""))
	if !errors.Is(err, ErrListenerProtocol) {
		t.Fatalf("err %v, want ErrListenerProtocol", err)
	}
}

// The protocols directory setting is gone: an old config says so instead
// of being half-read.
func TestServerProtocolsDirRejected(t *testing.T) {
	if _, err := DecodeServer(strings.NewReader("protocols = \"/etc/noisesh\"\n" + exampleServer)); err == nil {
		t.Fatal("protocols directory accepted")
	}
}

// LoadProtocolFile names the instance after the file when it has no name.
func TestLoadProtocolFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pq-default.toml")
	body := strings.Replace(exampleProtocol, `name   = "pq-default"             # human label`, "", 1)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := LoadProtocolFile(path)
	if err != nil || p.Protocol.Name != "pq-default" || p.Protocol.KEM != "MLKEM768-X25519" {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := LoadProtocolFile(filepath.Join(dir, "missing.toml")); err == nil {
		t.Fatal("missing protocol file accepted")
	}
}
