package noise

import (
	"errors"
	"net"
	"testing"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/protocol"
)

var errLocalBackend = errors.New("agent refused")

// failingNIKE and failingKEM are backends whose private operation fails,
// as an agent that refuses or has gone away does.
type failingNIKE struct{ agent.NIKEBackend }

func (failingNIKE) DH([]byte) ([]byte, error) { return nil, errLocalBackend }

type failingKEM struct{ agent.KEMBackend }

func (failingKEM) Decapsulate([]byte) ([]byte, error) { return nil, errLocalBackend }

func notMismatch(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no error", what)
	}
	if errors.Is(err, ErrProtocolMismatch) {
		t.Fatalf("%s: a local failure reported as a protocol mismatch: %v", what, err)
	}
}

// TestLocalFailuresAreNotMismatch: only the peer's bytes make a protocol
// mismatch; failures on this side keep their own errors.
func TestLocalFailuresAreNotMismatch(t *testing.T) {
	// Backend failures, on each side that uses its static key.
	nike := staticFor(t, xxInst).(agent.NIKEBackend)
	kemKey := staticFor(t, pqInst).(agent.KEMBackend)
	for _, c := range []struct {
		name     string
		inst     protocol.Instance
		ini, res StaticKey
	}{
		{"xx initiator", xxInst, failingNIKE{nike}, staticFor(t, xxInst)},
		{"xx responder", xxInst, staticFor(t, xxInst), failingNIKE{nike}},
		{"pqxx initiator", pqInst, failingKEM{kemKey}, staticFor(t, pqInst)},
		{"pqxx responder", pqInst, staticFor(t, pqInst), failingKEM{kemKey}},
	} {
		ini, err := Initiator(c.inst, c.ini, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := Responder(c.inst, c.res, nil)
		if err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		errc := make(chan error, 1)
		go func() {
			_, _, err := Run(res, b, nil)
			b.Close()
			errc <- err
		}()
		_, _, errI := Run(ini, a, nil)
		a.Close()
		errR := <-errc
		failing := errI
		if _, ok := c.res.(failingNIKE); ok {
			failing = errR
		}
		if _, ok := c.res.(failingKEM); ok {
			failing = errR
		}
		notMismatch(t, c.name, failing)
		if !errors.Is(failing, errLocalBackend) {
			t.Fatalf("%s: backend error lost: %v", c.name, failing)
		}
	}

	// Missing, wrong-kind and wrong-scheme keys, and unknown schemes.
	notMismatch(t, "nil key", func() error { _, err := Initiator(xxInst, nil, nil, nil); return err }())
	_, err := Initiator(xxInst, staticFor(t, pqInst), nil, nil)
	notMismatch(t, "KEM key for a NIKE instance", err)
	if !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("wrong kind: %v", err)
	}
	x448 := protocol.Instance{Kind: protocol.KindNoise, NIKE: "x448", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}
	_, err = Responder(x448, staticFor(t, xxInst), nil)
	notMismatch(t, "x25519 key for an x448 instance", err)
	_, err = Initiator(protocol.Instance{Kind: protocol.KindPQNoise, KEM: "no-such-kem", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}, staticFor(t, pqInst), nil, nil)
	notMismatch(t, "unknown scheme", err)

	// A payload too large to send is this side's mistake.
	ini, _ := Initiator(xxInst, staticFor(t, xxInst), nil, nil)
	_, err = ini.WriteMessage(make([]byte, MaxMessageSize+1))
	notMismatch(t, "oversize payload", err)

	// Write errors and a locally closed connection.
	_, _, err = Run(mustIni(t), failingRW{}, nil)
	notMismatch(t, "write error", err)
	a, b := net.Pipe()
	b.Close()
	a.Close()
	_, _, err = Run(mustIni(t), a, nil)
	notMismatch(t, "closed local conn", err)
	res, _ := Responder(xxInst, staticFor(t, xxInst), nil)
	a, b = net.Pipe()
	a.Close()
	_, _, err = Run(res, a, nil)
	notMismatch(t, "closed local conn while reading", err)
	b.Close()
}
