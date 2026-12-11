package e2e

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
)

// Killing the transport role mid-session must not hang anything: the
// in-flight client command returns promptly with an error, and the daemon
// tears down (a transport exit is fatal to the broker, which Pdeathsig-kills
// the session). TCP, so the kernel resets the client at once; a killed QUIC
// peer sends no close and the client would wait out the idle timeout.
func TestTransportKillEndsSession(t *testing.T) {
	if !privsepRunnable() {
		t.Skip("needs the privilege-separated daemon (run unprivileged, or NOISESH_TEST_ROOT=1)")
	}
	f := start(t, transport.NameTCP, classical)
	pid := f.transportPID()
	if pid == 0 {
		t.Fatal("no transport pid in the startup log")
	}
	done := make(chan result, 1)
	go func() {
		done <- f.noisesh(nil, "-o", "ControlMaster=no", f.dest(), "sleep 30")
	}()
	time.Sleep(2 * time.Second) // let the handshake and exec start
	p, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Kill(); err != nil {
		t.Fatal(err)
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

// A role dying takes the daemon down with a non-zero exit that names the
// role and how it died, not a silent exit 0.
func TestRoleDeathIsReported(t *testing.T) {
	if !privsepRunnable() {
		t.Skip("needs the privilege-separated daemon (run unprivileged, or NOISESH_TEST_ROOT=1)")
	}
	f := start(t, transport.NameTCP, classical)
	pid := f.transportPID()
	if pid == 0 {
		t.Fatal("no transport pid in the startup log")
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Kill(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- f.daemon.Wait() }()
	select {
	case err := <-exited:
		if err == nil {
			t.Fatal("noiseshd exited 0 after its transport role was killed")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("noiseshd kept running after its transport role was killed")
	}
	log := f.daemonLog()
	if !strings.Contains(log, "transport role exited") || !strings.Contains(log, "killed") {
		t.Fatalf("daemon log does not name the dead role and its signal:\n%s", log)
	}
}

// highctidh opens /dev/urandom on first use and exit(1)s when it cannot,
// which capability mode forbids: a CTIDH protocol must still work through
// the sandboxed transport role.
func TestCTIDHThroughSandboxedTransport(t *testing.T) {
	if !privsepRunnable() {
		t.Skip("needs the privilege-separated daemon (run unprivileged, or NOISESH_TEST_ROOT=1)")
	}
	f := start(t, transport.NameTCP, protoSpec{"pqnoise", "CTIDH512-X25519", "kem"})
	r := f.noisesh(nil, "-o", "ControlMaster=no", f.dest(), "echo ctidh-ok")
	if r.code != 0 || !strings.Contains(string(r.stdout), "ctidh-ok") {
		t.Fatalf("code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
}

// TestSessionLeaksNoDescriptors: the user's programs inherit only stdin,
// stdout and stderr. The session role's log descriptor and its socketpair
// to the transport must not reach them: a leaked log pipe kept daemon(8)
// alive after noiseshd exited (a user's zellij server held it), and the
// socketpair is the session's channel into the server.
func TestSessionLeaksNoDescriptors(t *testing.T) {
	if !privsepRunnable() {
		t.Skip("needs the privilege-separated daemon (run unprivileged, or NOISESH_TEST_ROOT=1)")
	}
	f := start(t, transport.NameTCP, classical)
	const probe = `for fd in 3 4 5 6 7 8 9; do (eval ": >&$fd") 2>/dev/null && echo "open $fd"; done; echo end`
	r := f.noisesh(nil, "-o", "ControlMaster=no", f.dest(), probe)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if out := strings.TrimSpace(string(r.stdout)); out != "end" {
		t.Fatalf("descriptors leaked into the user's shell:\n%s", out)
	}
}
