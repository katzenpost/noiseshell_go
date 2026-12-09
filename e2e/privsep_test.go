package e2e

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
)

// Killing the transport role mid-session drops the connection: the client
// command returns promptly with an error (it does not hang), because the
// relay socketpair closes and the session process's multiplexer ends.
func TestTransportKillEndsSession(t *testing.T) {
	// TCP, so the kernel resets the client promptly when the transport
	// dies (a killed QUIC peer sends no close and the client would wait
	// out the idle timeout). The point is that the session process exits
	// and nothing on the server side hangs.
	f := start(t, transport.NameTCP, classical)
	if f.transPID == 0 {
		t.Fatal("no transport pid in the startup log")
	}
	done := make(chan result, 1)
	go func() {
		done <- f.noisesh(nil, "-o", "ControlMaster=no", f.dest(), "sleep 30")
	}()
	time.Sleep(2 * time.Second)
	p, err := os.FindProcess(f.transPID)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Kill(); err != nil {
		t.Fatal(err)
	}
	// The session process notices the relay close and ends; the daemon
	// logs it.
	deadline := time.Now().Add(15 * time.Second)
	for !sessionEnded(f) {
		if time.Now().After(deadline) {
			t.Fatal("the session process did not end after the transport was killed")
		}
		time.Sleep(100 * time.Millisecond)
	}
	select {
	case r := <-done:
		if r.code == 0 {
			t.Fatalf("client reported success after the transport died: %q", r.stderr)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("client hung after the transport was killed")
	}
}

// sessionEnded reports whether the daemon has logged a session ending.
func sessionEnded(f *fixture) bool {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	return strings.Contains(f.daemonErr.String(), "session connection ended")
}

// A connection refused after the handshake (wrong user) is reported to the
// client as a generic refusal naming only the host, under privsep.
func TestPrivsepRefusalIsGeneric(t *testing.T) {
	f := start(t, transport.NameTCP, classical)
	r := f.noisesh(nil, "-o", "ControlMaster=no", "-l", "nobody-"+f.user, hostName, "true")
	if r.code != 255 || len(r.stdout) != 0 {
		t.Fatalf("refused: code %d stdout %q", r.code, r.stdout)
	}
	if !strings.Contains(string(r.stderr), "authentication refused by "+f.address) {
		t.Fatalf("stderr %q", r.stderr)
	}
}

var _ = context.Background
