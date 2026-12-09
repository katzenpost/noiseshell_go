package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/katzenpost/hpqc/util"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/internal/testutil"
	"github.com/katzenpost/noiseshell_go/keyfile"
)

// fakePrompts makes every passphrase prompt return a fresh copy of pass
// and records the buffers handed out.
func fakePrompts(t *testing.T, pass string) *[][]byte {
	t.Helper()
	var given [][]byte
	old := readPass
	readPass = func(string) ([]byte, error) {
		b := []byte(pass)
		given = append(given, b)
		return b, nil
	}
	t.Cleanup(func() { readPass = old })
	return &given
}

func testAgent(t *testing.T) {
	t.Helper()
	path := filepath.Join(testutil.ShortTempDir(t), agent.SocketName)
	srv, err := agent.Listen(path, agent.NewStore(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go srv.Serve(ctx)
	t.Setenv(agent.EnvAuthSock, path)
}

func requireZeroed(t *testing.T, what string, given [][]byte) {
	t.Helper()
	if len(given) == 0 {
		t.Fatalf("%s: no passphrase was read", what)
	}
	for _, b := range given {
		if !util.CtIsZero(b) {
			t.Fatalf("%s: passphrase %q left in memory", what, b)
		}
	}
}

// TestLockUnlockZeroPassphrase: lock and unlock zero the passphrase they
// read once it has been sent.
func TestLockUnlockZeroPassphrase(t *testing.T) {
	testAgent(t)
	for _, cmd := range []func() error{
		func() error { return lockCmd().Execute() },
		func() error { return unlockCmd().Execute() },
	} {
		given := fakePrompts(t, "lock me")
		if err := cmd(); err != nil {
			t.Fatal(err)
		}

		requireZeroed(t, "lock/unlock", *given)
	}
}

// TestAddZeroesSecrets: add zeroes the key file passphrase (every try)
// and the decrypted private key once the key is sent.
func TestAddZeroesSecrets(t *testing.T) {
	testAgent(t)
	k, err := keyfile.Generate(keyfile.KindNIKE, "x25519", nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := keyfile.Encrypt(k, []byte("right"), keyfile.KDFParams{Time: 1, MemoryKiB: 8, Threads: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id")
	if err := keyfile.Save(path, f); err != nil {
		t.Fatal(err)
	}
	var given [][]byte
	answers := []string{"wrong", "right"}
	old := readPass
	readPass = func(string) ([]byte, error) {
		b := []byte(answers[0])
		answers = answers[1:]
		given = append(given, b)
		return b, nil
	}
	defer func() { readPass = old }()
	var sent *keyfile.Key
	oldLoad := onDecrypted
	onDecrypted = func(k *keyfile.Key) { sent = k }
	defer func() { onDecrypted = oldLoad }()
	cmd := addCmd()
	cmd.SetArgs([]string{path})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	requireZeroed(t, "add passphrase", given)
	if len(given) != 2 {
		t.Fatalf("%d prompts, want 2", len(given))
	}
	if sent == nil || !util.CtIsZero(sent.Private) {
		t.Fatal("decrypted private key left in memory after add")
	}
}
