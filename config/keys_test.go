package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestKnownHostsRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", KnownHostsFile)
	kh, err := LoadKnownHosts(path)
	if err != nil {
		t.Fatalf("missing file must load as empty: %v", err)
	}
	if kh.Lookup("h:1") != nil {
		t.Fatal("empty lookup")
	}
	key := bytes.Repeat([]byte{7}, 32)
	kh.Add(KnownHost{Address: "h:1", Scheme: "x25519", Key: key, Comment: "first"})
	if err := SaveKnownHosts(path, kh); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != PrivateFileMode {
		t.Fatalf("mode %v %v", st.Mode(), err)
	}
	again, err := LoadKnownHosts(path)
	if err != nil {
		t.Fatal(err)
	}
	e := again.Lookup("h:1")
	if e == nil || e.Scheme != "x25519" || !bytes.Equal(e.Key, key) || e.Comment != "first" {
		t.Fatalf("entry %+v", e)
	}
	// Add replaces an entry for the same address.
	again.Add(KnownHost{Address: "h:1", Scheme: "x25519", Key: bytes.Repeat([]byte{8}, 32)})
	if len(again.Hosts) != 1 || again.Lookup("h:1").Key[0] != 8 {
		t.Fatalf("replace: %+v", again.Hosts)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=") {
		t.Fatalf("key is not base64 in the file:\n%s", raw)
	}
}

func TestKnownHostsBadKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), KnownHostsFile)
	os.WriteFile(path, []byte("[[host]]\naddress = \"h:1\"\nscheme = \"x25519\"\nkey = \"not base64!\"\n"), 0o600)
	if _, err := LoadKnownHosts(path); err == nil {
		t.Fatal("bad base64 accepted")
	}
}

func TestAuthorized(t *testing.T) {
	path := filepath.Join(t.TempDir(), AuthorizedFile)
	a, err := LoadAuthorized(path)
	if err != nil {
		t.Fatalf("missing file must load as empty: %v", err)
	}
	key := bytes.Repeat([]byte{9}, 32)
	if a.Authorized("x25519", key) {
		t.Fatal("empty file authorizes")
	}
	a.Keys = append(a.Keys, AuthorizedKey{Scheme: "x25519", Key: key, Comment: "laptop"})
	if err := SaveAuthorized(path, a); err != nil {
		t.Fatal(err)
	}
	b, err := LoadAuthorized(path)
	if err != nil {
		t.Fatal(err)
	}
	if !b.Authorized("x25519", key) || b.Authorized("X25519", key[:31]) || b.Authorized("MLKEM768-X25519", key) {
		t.Fatal("authorization")
	}
	// Scheme names compare case-insensitively like hpqc's registry.
	if !b.Authorized("X25519", key) {
		t.Fatal("scheme case")
	}
}

func TestServerDefaultsAndEnv(t *testing.T) {
	s, err := DecodeServer(strings.NewReader(exampleServer))
	if err != nil {
		t.Fatal(err)
	}
	if s.HostKey != filepath.Join(SystemConfigDir, HostKeyFile) || s.Protocols != filepath.Join(SystemConfigDir, ProtocolsDir) {
		t.Fatalf("defaults %+v", s)
	}
	if got := s.AcceptEnv; len(got) != 1 || got[0] != DefaultAcceptEnv[0] {
		t.Fatalf("accept_env default %v", got)
	}
	s, err = DecodeServer(strings.NewReader("host_key = \"/k\"\nprotocols = \"/p\"\naccept_env = [\"LANG\", \"GIT_PROTOCOL\"]\n" + exampleServer))
	if err != nil {
		t.Fatal(err)
	}
	if s.HostKey != "/k" || s.Protocols != "/p" || len(s.AcceptEnv) != 2 || !s.EnvAccepted("LANG") || s.EnvAccepted("PATH") {
		t.Fatalf("%+v", s)
	}
}

func TestLoadProtocolNamed(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "pq-default"+ProtocolFileSuffix), []byte(exampleProtocol), 0o644)
	in, err := LoadProtocolNamed(dir, "pq-default")
	if err != nil || in.Protocol.KEM != "MLKEM768-X25519" {
		t.Fatalf("%+v %v", in, err)
	}
	if _, err := LoadProtocolNamed(dir, "missing"); err == nil {
		t.Fatal("missing protocol accepted")
	}
	if _, err := LoadProtocolNamed(dir, "../etc"); err == nil {
		t.Fatal("path in protocol name accepted")
	}
}

func TestResolveHost(t *testing.T) {
	c, err := DecodeClient(strings.NewReader(exampleClient))
	if err != nil {
		t.Fatal(err)
	}
	h := c.Resolve("build", 0)
	if h.Address != "build.example.net:7447" || h.User != "d" || h.Transport != "quic" || h.Protocol != "pq-default" {
		t.Fatalf("%+v", h)
	}
	// -p overrides the entry's port; a literal host gets the default port
	// and the defaults' protocol.
	if h := c.Resolve("build", 2222); h.Address != "build.example.net:2222" {
		t.Fatalf("%+v", h)
	}
	if h := c.Resolve("10.0.0.1", 0); h.Address != "10.0.0.1:7447" || h.Protocol != "pq-default" || h.Name != "10.0.0.1" {
		t.Fatalf("%+v", h)
	}
	if h := c.Resolve("[::1]:5", 0); h.Address != "[::1]:5" {
		t.Fatalf("%+v", h)
	}
	if h := c.Resolve("::1", 9); h.Address != "[::1]:9" {
		t.Fatalf("%+v", h)
	}
}

// TestUpdateKnownHostsConcurrent: concurrent load-modify-save updates
// (each with its own file handles, as separate noisesh processes have)
// lose nothing and leave no temp file behind.
func TestUpdateKnownHostsConcurrent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, KnownHostsFile)
	const n = 16
	key := bytes.Repeat([]byte{7}, 32)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := UpdateKnownHosts(path, func(k *KnownHostsFileData) error {
				k.Add(KnownHost{Address: fmt.Sprintf("h%d:1", i), Scheme: "x25519", Key: key})
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	kh, err := LoadKnownHosts(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		if kh.Lookup(fmt.Sprintf("h%d:1", i)) == nil {
			t.Errorf("host %d lost", i)
		}
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.Name() != KnownHostsFile && e.Name() != KnownHostsFile+lockSuffix {
			t.Errorf("left behind: %s", e.Name())
		}
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != PrivateFileMode {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
}
