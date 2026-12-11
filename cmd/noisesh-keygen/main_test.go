package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/katzenpost/noiseshell_go/config"
	fpvisual "github.com/katzenpost/noiseshell_go/fingerprint"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/protocol"
)

// fastKDF keeps the tests quick.
var fastKDF = []string{"--kdf-memory", "1024", "--kdf-time", "1"}

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	root := newRoot()
	root.SetOut(&out)
	root.SetErr(&errb)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestKeyNewNoPassphrase(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "k")
	stdout, err := run(t, append([]string{"key", "new", "--kind", "nike", "--scheme", "x25519", "--out", out, "--no-passphrase", "--comment", "c@h"}, fastKDF...)...)
	if err != nil {
		t.Fatal(err)
	}
	f, err := keyfile.Load(out)
	if err != nil {
		t.Fatal(err)
	}
	if f.Kind != keyfile.KindNIKE || f.Scheme != "x25519" || f.Comment != "c@h" || f.KDF.MKiB != 1024 || f.KDF.T != 1 {
		t.Fatalf("header %+v", f.Header)
	}
	if _, err := keyfile.Decrypt(f, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, f.Fingerprint()) || !strings.Contains(stdout, out+keyfile.PublicSuffix) {
		t.Fatalf("stdout %q", stdout)
	}
	pub, err := os.ReadFile(out + keyfile.PublicSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pub), "X25519 PUBLIC KEY") {
		t.Fatalf("pub file %s", pub)
	}
	// Refuses to overwrite.
	if _, err := run(t, append([]string{"key", "new", "--kind", "nike", "--scheme", "x25519", "--out", out, "--no-passphrase"}, fastKDF...)...); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrite: %v", err)
	}
}

func TestKeyNewPassphraseFileAndSubcommands(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "k")
	pf := writeFile(t, filepath.Join(dir, "pass"), "hunter2\n")
	if _, err := run(t, append([]string{"key", "new", "--kind", "kem", "--scheme", "MLKEM768-X25519", "--out", out, "--passphrase-file", pf}, fastKDF...)...); err != nil {
		t.Fatal(err)
	}
	f, err := keyfile.Load(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keyfile.Decrypt(f, []byte("hunter2")); err != nil {
		t.Fatalf("trailing newline must be stripped: %v", err)
	}

	pubOut, err := run(t, "key", "pub", out)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := f.PublicPEM()
	if pubOut != string(want) {
		t.Fatalf("key pub printed %q want %q", pubOut, want)
	}
	fpOut, err := run(t, "key", "fingerprint", out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(fpOut) != f.Fingerprint()+" MLKEM768-X25519" {
		t.Fatalf("fingerprint output %q", fpOut)
	}
	// fingerprint also accepts a public key file.
	fpPub, err := run(t, "key", "fingerprint", out+keyfile.PublicSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(fpPub, f.Fingerprint()) {
		t.Fatalf("fingerprint of pub file %q", fpPub)
	}
	// --visual adds the identicon and the words.
	vis, err := run(t, "key", "fingerprint", "--visual", out)
	if err != nil {
		t.Fatal(err)
	}
	if words, _ := fpvisual.Words(f.Fingerprint()); !strings.HasPrefix(vis, fpOut) || !strings.Contains(vis, "words: "+words) || !strings.Contains(vis, "┌") {
		t.Fatalf("visual fingerprint %q", vis)
	}

	nf := writeFile(t, filepath.Join(dir, "newpass"), "s3cret")
	if _, err := run(t, append([]string{"key", "passwd", out, "--passphrase-file", pf, "--new-passphrase-file", nf}, fastKDF...)...); err != nil {
		t.Fatal(err)
	}
	f2, err := keyfile.Load(out)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := keyfile.Decrypt(f2, []byte("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k2.Public, f.Pub) || bytes.Equal(f2.KDF.Salt, f.KDF.Salt) {
		t.Fatal("passwd must keep the key and pick a fresh salt")
	}
	// Wrong old passphrase.
	if _, err := run(t, "key", "passwd", out, "--passphrase-file", pf, "--new-passphrase-file", nf); !errors.Is(err, keyfile.ErrPassphrase) {
		t.Fatalf("want ErrPassphrase, got %v", err)
	}
}

func TestKeyNewEmptyPassphraseNeedsFlag(t *testing.T) {
	dir := t.TempDir()
	pf := writeFile(t, filepath.Join(dir, "empty"), "\n")
	_, err := run(t, append([]string{"key", "new", "--kind", "nike", "--scheme", "x25519", "--out", filepath.Join(dir, "k"), "--passphrase-file", pf}, fastKDF...)...)
	if !errors.Is(err, errEmptyPassphrase) {
		t.Fatalf("want errEmptyPassphrase, got %v", err)
	}
}

func TestKeyNewPassphraseFD(t *testing.T) {
	dir := t.TempDir()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString("fdpass\n"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	defer r.Close()
	// readPassFD closes the descriptor it is given, as the CLI contract
	// says; hand it a duplicate so r's own finalizer cannot later close a
	// reused descriptor number.
	fd, err := syscall.Dup(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "k")
	if _, err := run(t, append([]string{"key", "new", "--kind", "nike", "--scheme", "x25519", "--out", out, "--passphrase-fd", strconv.Itoa(fd)}, fastKDF...)...); err != nil {
		t.Fatal(err)
	}
	f, err := keyfile.Load(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keyfile.Decrypt(f, []byte("fdpass")); err != nil {
		t.Fatal(err)
	}
}

func TestKeyNewDefaultsToHomeKeysDir(t *testing.T) {
	data := t.TempDir()
	t.Setenv(config.EnvHome, data)
	if _, err := run(t, append([]string{"key", "new", "--kind", "kem", "--scheme", "mlkem768-x25519", "--no-passphrase"}, fastKDF...)...); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(data, config.KeysDir, defaultKeyPrefix+"mlkem768-x25519")
	if _, err := os.Stat(want); err != nil {
		t.Fatal(err)
	}
}

func TestKeyNewRejectsBadArgs(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"key", "new", "--kind", "kem", "--out", filepath.Join(dir, "a"), "--no-passphrase"},                       // no scheme
		{"key", "new", "--scheme", "x25519", "--out", filepath.Join(dir, "b"), "--no-passphrase"},                  // no kind
		{"key", "new", "--kind", "rsa", "--scheme", "x25519", "--out", filepath.Join(dir, "c"), "--no-passphrase"}, // bad kind
		{"key", "new", "--kind", "kem", "--scheme", "nope", "--out", filepath.Join(dir, "d"), "--no-passphrase"},   // bad scheme
	} {
		if _, err := run(t, append(args, fastKDF...)...); err == nil {
			t.Errorf("%v: want error", args)
		}
	}
}

const pqString = "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b"

func TestProtocolNewShowImport(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "pq.toml")
	if _, err := run(t, "protocol", "new", "--kind", "pqnoise", "--kem", "MLKEM768-X25519", "--name", "pq-default", "--out", f); err != nil {
		t.Fatal(err)
	}
	show, err := run(t, "protocol", "show", f)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(show) != pqString {
		t.Fatalf("show %q", show)
	}
	src, _ := os.ReadFile(f)
	p, err := config.DecodeProtocol(bytes.NewReader(src))
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	if p.Protocol.Name != "pq-default" || p.Protocol.Cipher != protocol.CipherChaChaPoly || p.Protocol.Hash != protocol.HashBLAKE2b {
		t.Fatalf("%+v", p.Protocol)
	}

	g := filepath.Join(dir, "imported.toml")
	if _, err := run(t, "protocol", "import", "Noise_XX_x25519_AESGCM_SHA256", "--name", "classic", "--out", g); err != nil {
		t.Fatal(err)
	}
	show, err = run(t, "protocol", "show", g)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(show) != "Noise_XX_x25519_AESGCM_SHA256" {
		t.Fatalf("show imported %q", show)
	}
	// Classical new with explicit cipher and hash.
	h := filepath.Join(dir, "c.toml")
	if _, err := run(t, "protocol", "new", "--kind", "noise", "--nike", "x448", "--cipher", "AESGCM", "--hash", "SHA512", "--name", "c", "--out", h); err != nil {
		t.Fatal(err)
	}
	if show, _ = run(t, "protocol", "show", h); strings.TrimSpace(show) != "Noise_XX_x448_AESGCM_SHA512" {
		t.Fatalf("show %q", show)
	}
	// Errors.
	if _, err := run(t, "protocol", "import", "Noise_IK_x25519_ChaChaPoly_BLAKE2b", "--out", filepath.Join(dir, "x.toml")); !errors.Is(err, protocol.ErrInvalid) {
		t.Fatalf("IK must be rejected: %v", err)
	}
	if _, err := run(t, "protocol", "new", "--kind", "pqnoise", "--nike", "x25519", "--out", filepath.Join(dir, "y.toml")); !errors.Is(err, protocol.ErrInvalid) {
		t.Fatalf("pqnoise with nike: %v", err)
	}
	if _, err := run(t, "protocol", "new", "--kind", "noise", "--nike", "x25519", "--out", f); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrite: %v", err)
	}
}

func TestProtocolImportDefaultsToHome(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv(config.EnvHome, cfg)
	if _, err := run(t, "protocol", "import", pqString, "--name", "pq-default"); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(cfg, config.ProtocolsDir, "pq-default"+protocolFileSuffix)
	show, err := run(t, "protocol", "show", want)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(show) != pqString {
		t.Fatalf("show %q", show)
	}
}

// TestKeyNewRejectsKDFMemoryBelowEightP: --kdf-memory below 8 KiB per
// Argon2id lane is refused (RFC 9106), and nothing is written.
func TestKeyNewRejectsKDFMemoryBelowEightP(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "k")
	min := strconv.Itoa(8 * keyfile.DefaultArgon2Threads)
	low := strconv.Itoa(8*keyfile.DefaultArgon2Threads - 1)
	_, err := run(t, "key", "new", "--kind", "nike", "--scheme", "x25519", "--out", out, "--no-passphrase", "--kdf-time", "1", "--kdf-memory", low)
	if err == nil || !strings.Contains(err.Error(), "8*p") {
		t.Fatalf("--kdf-memory %s: want an m_kib < 8*p error, got %v", low, err)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key file written despite the error: %v", err)
	}
	if _, err := run(t, "key", "new", "--kind", "nike", "--scheme", "x25519", "--out", out, "--no-passphrase", "--kdf-time", "1", "--kdf-memory", min); err != nil {
		t.Fatalf("--kdf-memory %s: %v", min, err)
	}
}

// An existing key (or its .pub) is reported before any passphrase is
// asked for: with no passphrase source at all, the error is "exists", not
// a prompt.
func TestKeyNewExistingFailsBeforePrompt(t *testing.T) {
	dir := t.TempDir()
	for _, existing := range []string{"k", "k" + keyfile.PublicSuffix} {
		out := filepath.Join(dir, "k")
		os.Remove(out)
		os.Remove(out + keyfile.PublicSuffix)
		writeFile(t, filepath.Join(dir, existing), "")
		_, err := run(t, append([]string{"key", "new", "--kind", "nike", "--scheme", "x25519", "--out", out}, fastKDF...)...)
		if !errors.Is(err, os.ErrExist) {
			t.Fatalf("%s exists: want os.ErrExist before the prompt, got %v", existing, err)
		}
	}
}
