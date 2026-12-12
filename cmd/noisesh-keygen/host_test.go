package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/config"
)

func TestHostAdd(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(config.EnvHome, dir)
	// 0xfb 0xff ... encodes with + and / so the fragment encoding is
	// exercised.
	key := append([]byte{0xfb, 0xff, 0xfe}, bytes.Repeat([]byte{5}, 29)...)
	q := url.Values{}
	q.Set("proto", "Noise_XX_x25519_ChaChaPoly_BLAKE2b")
	q.Set("key", base64.StdEncoding.EncodeToString(key))
	line := "noisesh://example.net:7447/#" + q.Encode()
	out, err := run(t, "host", "add", line, "--name", "classic")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "example.net:7447") || !strings.Contains(out, "BLAKE2b:") {
		t.Fatalf("out %q", out)
	}
	kh, err := config.LoadKnownHosts(filepath.Join(dir, config.KnownHostsFile))
	if err != nil {
		t.Fatal(err)
	}
	e := kh.Lookup("example.net:7447")
	if e == nil || e.Scheme != "x25519" || !bytes.Equal(e.Key, key) {
		t.Fatalf("entry %+v", e)
	}
	p, err := config.LoadProtocolNamed(dir, "classic")
	if err != nil || p.Protocol.NIKE != "x25519" || p.Protocol.Name != "classic" {
		t.Fatalf("%+v %v", p, err)
	}
	// Idempotent: the same line again (here first from stdin) is fine; a
	// conflicting protocol under the same name is refused.
	root := newRoot()
	root.SetIn(strings.NewReader(line + "\n"))
	root.SetOut(&bytes.Buffer{})
	root.SetArgs([]string{"host", "add", "-", "--name", "classic"})
	if err := root.Execute(); err != nil {
		t.Fatalf("host add -: %v", err)
	}
	if _, err := run(t, "host", "add", line, "--name", "classic"); err != nil {
		t.Fatal(err)
	}
	q.Set("proto", "Noise_XX_x25519_AESGCM_SHA256")
	if _, err := run(t, "host", "add", "noisesh://example.net:7447/#"+q.Encode(), "--name", "classic"); !errors.Is(err, errProtocolConflict) {
		t.Fatalf("conflict: %v", err)
	}
	for _, bad := range []string{"https://x:1/#proto=a&key=b", "noisesh://x/#proto=Noise_XX_x25519_ChaChaPoly_BLAKE2b&key=AA==", "noisesh://x:1/#key=AA==", "noisesh://x:1/#proto=Noise_XX_x25519_ChaChaPoly_BLAKE2b&key=!!"} {
		if _, err := run(t, "host", "add", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// A PEM public key also works.
	pem := "-----BEGIN X25519 PUBLIC KEY-----\n" + base64.StdEncoding.EncodeToString(key) + "\n-----END X25519 PUBLIC KEY-----\n"
	q.Set("proto", "Noise_XX_x25519_ChaChaPoly_BLAKE2b")
	q.Set("key", pem)
	if _, err := run(t, "host", "add", "noisesh://pem.example:1/#"+q.Encode(), "--name", "classic"); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove
}

// Protocol files sit beside config.toml, known_hosts.toml and
// authorized.toml, so those names are refused, before anything is written.
func TestHostAddReservedName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(config.EnvHome, dir)
	q := url.Values{}
	q.Set("proto", "Noise_XX_x25519_ChaChaPoly_BLAKE2b")
	q.Set("key", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32)))
	line := "noisesh://example.net:7447/#" + q.Encode()
	for _, name := range []string{"config", "known_hosts", "authorized"} {
		if _, err := run(t, "host", "add", line, "--name", name); !errors.Is(err, config.ErrProtocolName) {
			t.Fatalf("%s: %v, want ErrProtocolName", name, err)
		}
		if _, err := run(t, "protocol", "new", "--kind", "noise", "--nike", "x25519", "--name", name); !errors.Is(err, config.ErrProtocolName) {
			t.Fatalf("protocol new %s: %v, want ErrProtocolName", name, err)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("wrote %v", entries)
	}
}
