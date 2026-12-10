package e2e

import (
	"bytes"
	"context"
	"io"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"

	"github.com/katzenpost/noiseshell_go/predict"
	"github.com/katzenpost/noiseshell_go/session"
	"github.com/katzenpost/noiseshell_go/transport"
)

// lockedBuffer collects a pty's output for polling.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) contains(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(l.b.String(), s)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestLastContactBanner stops the server (its transport role under
// privsep) while noisesh runs a shell on a terminal: after mosh's 6.5 s
// the top row says when the server was last heard from; once the server
// runs again the session carries on (the client may have migrated to a
// new socket meanwhile, phase 5c).
func TestLastContactBanner(t *testing.T) {
	f := start(t, transport.NameQUIC, classical)
	pid := f.daemon.Process.Pid
	if !f.noPrivsep {
		pid = f.transportPID()
	}
	if pid == 0 {
		t.Fatal("no server pid")
	}
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout+time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bins.noisesh, "-o", "ControlMaster=no", f.dest())
	cmd.Env = append(xdgEnv(f.clientCfg, f.clientDat), "TERM=xterm")
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 24, Cols: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer ptmx.Close()
	var out lockedBuffer
	go io.Copy(&out, ptmx)
	waitOut := func(what string, bound time.Duration) {
		t.Helper()
		for deadline := time.Now().Add(bound); !out.contains(what); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("no %q within %v in %q", what, bound, out.String())
			}
		}
	}
	time.Sleep(time.Second)
	ptmx.Write([]byte("echo ready-$((1+1))\r"))
	waitOut("ready-2", 10*time.Second)

	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	cont := func() { syscall.Kill(pid, syscall.SIGCONT) }
	t.Cleanup(cont)
	waitOut("noisesh: Last contact ", predict.ServerLateThreshold+session.PingInterval+5*time.Second)
	// Long enough for the client to try a new socket.
	time.Sleep(session.PortHopInterval)
	cont()
	ptmx.Write([]byte("echo back-$((2+2))\r"))
	waitOut("back-4", 30*time.Second)
	ptmx.Write([]byte("exit 3\r"))
	err = cmd.Wait()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 3 {
		t.Fatalf("exit %v, output %q", err, out.String())
	}
}
