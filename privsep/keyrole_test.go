package privsep

import (
	"bytes"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/privsep/ipc"
)

func keyBackend(t *testing.T) agent.Backend {
	t.Helper()
	k, err := keyfile.Generate(keyfile.KindNIKE, "x25519", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := agent.SoftKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The key role answers a well-formed DH and rejects a malformed one (a
// wrong-length peer key is a transport bug, so it is a fatal violation the
// server logs), while a crypto failure on valid-sized input is a non-fatal
// result so one bad handshake cannot kill the shared key process.
func TestKeyRoleRequests(t *testing.T) {
	backend := keyBackend(t)
	client, server, err := func() (*ipc.Conn, *ipc.Conn, error) {
		a, childEnd, err := ipc.Pair()
		if err != nil {
			return nil, nil, err
		}
		b, err := ipc.New(childEnd)
		return a, b, err
	}()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ks := &keyServer{backend: backend}
	var logbuf bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- ipc.Serve(server, ks.table(), slog.New(slog.NewTextHandler(&logbuf, nil))) }()

	// Info, then a valid DH (peer = the backend's own public key).
	var info KeyInfoReply
	if _, err := client.Request(tKeyInfo, nil, tKeyInfoReply, &info); err != nil || info.Scheme != "x25519" {
		t.Fatalf("info %+v %v", info, err)
	}
	var res KeyResult
	if _, err := client.Request(tKeyDH, KeyDH{Peer: backend.Public()}, tKeyResult, &res); err != nil || !res.OK || len(res.Secret) == 0 {
		t.Fatalf("valid DH: %+v %v", res, err)
	}
	// A malformed DH (short peer) is fatal: the server closes and logs it.
	if _, err := client.Request(tKeyDH, KeyDH{Peer: []byte{1, 2, 3}}, tKeyResult, &res); !errors.Is(err, ipc.ErrClosed) {
		t.Fatalf("malformed DH should close the link: %v", err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ipc.ErrViolation) {
			t.Fatalf("server error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("key server did not stop")
	}
	if !bytes.Contains(logbuf.Bytes(), []byte("peer public key")) {
		t.Fatalf("the rejection was not logged: %q", logbuf.String())
	}
}
