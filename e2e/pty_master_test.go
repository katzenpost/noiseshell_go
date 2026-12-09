package e2e

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/master"
	"github.com/katzenpost/noiseshell_go/transport"
)

// TestPTYSession runs noisesh on a client-side pseudo-terminal with no
// command, types into the remote shell and leaves.
func TestPTYSession(t *testing.T) {
	f := start(t, transport.NameQUIC, classical)
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bins.noisesh, f.dest())
	cmd.Env = append(xdgEnv(f.clientCfg, f.clientDat), "TERM=dumb")
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 30, Cols: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer ptmx.Close()
	var out bytes.Buffer
	done := make(chan struct{})
	go func() {
		io.Copy(&out, ptmx)
		close(done)
	}()
	time.Sleep(time.Second) // the remote shell's prompt
	ptmx.Write([]byte("stty size; echo hi-$((20+3)) $TERM\r"))
	time.Sleep(500 * time.Millisecond)
	ptmx.Write([]byte("exit 4\r"))
	err = cmd.Wait()
	<-done
	s := out.String()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 4 {
		t.Fatalf("exit %v, output %q", err, s)
	}
	for _, want := range []string{"30 100", "hi-23 dumb"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in %q", want, s)
		}
	}
}

// TestConnectionMaster runs two concurrent invocations to the same host
// and checks the server saw one handshake.
func TestConnectionMaster(t *testing.T) {
	f := start(t, transport.NameQUIC, classical)
	authenticated := func() int {
		f.logMu.Lock()
		defer f.logMu.Unlock()
		return strings.Count(f.daemonErr.String(), "msg=authenticated")
	}
	run2 := func(extra ...string) (result, result) {
		type r struct{ res result }
		first := make(chan result, 1)
		go func() {
			first <- f.noisesh(nil, append(append([]string{}, extra...), f.dest(), "sleep 2; echo first")...)
		}()
		time.Sleep(700 * time.Millisecond)
		second := f.noisesh(strings.NewReader("via master\n"), append(append([]string{}, extra...), f.dest(), "cat; exit 9")...)
		return <-first, second
	}
	before := authenticated()
	r1, r2 := run2()
	if r1.code != 0 || string(r1.stdout) != "first\n" {
		t.Fatalf("first: %d %q %q", r1.code, r1.stdout, r1.stderr)
	}
	if r2.code != 9 || string(r2.stdout) != "via master\n" {
		t.Fatalf("second: %d %q %q", r2.code, r2.stdout, r2.stderr)
	}
	if n := authenticated() - before; n != 1 {
		t.Fatalf("%d handshakes for two shared invocations, want 1", n)
	}
	// The master exited with its last session: its socket is gone.
	matches, _ := filepath.Glob(filepath.Join(runtimeDir, config.AppDir, master.SocketPrefix+"*"))
	if len(matches) != 0 {
		t.Fatalf("master sockets left behind: %v", matches)
	}
	// ControlMaster=no: two handshakes.
	before = authenticated()
	r1, r2 = run2("-o", "ControlMaster=no")
	if r1.code != 0 || r2.code != 9 {
		t.Fatalf("unshared: %d %d", r1.code, r2.code)
	}
	if n := authenticated() - before; n != 2 {
		t.Fatalf("%d handshakes with ControlMaster=no, want 2", n)
	}
	// A stale socket (nothing listening) is removed and the connection
	// made directly.
	protoStr := "Noise_XX_x25519_ChaChaPoly_BLAKE2b"
	stale := master.SocketPath(filepath.Join(runtimeDir, config.AppDir), f.address, f.user, protoStr)
	os.MkdirAll(filepath.Dir(stale), 0o700)
	if err := os.WriteFile(stale, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r := f.noisesh(nil, f.dest(), "echo", "after-stale")
	if r.code != 0 || string(r.stdout) != "after-stale\n" {
		t.Fatalf("stale: %d %q %q", r.code, r.stdout, r.stderr)
	}
}
