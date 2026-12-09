package e2e

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/internal/testutil"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/transport"
)

// startAgent runs noisesh-agent -D (in the foreground, as a supervisor
// would) on its own short socket and returns it once the agent is
// listening.
func startAgent(t *testing.T, f *fixture) (sock string, kill func()) {
	t.Helper()
	sock = filepath.Join(testutil.ShortTempDir(t), "agent.sock")
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bins.agent, "-D")
	cmd.Env = append(xdgEnv(f.clientCfg, f.clientDat), agent.EnvAuthSock+"="+sock)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); cmd.Wait() })
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); err == nil {
			return sock, cancel
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("noisesh-agent did not create its socket")
	return "", cancel
}

// TestAgentDaemonises: the documented eval "$(noisesh-agent)" starts the
// agent in the background, returns at once, and leaves the shell able to
// use it; noisesh-agent -k then stops it and removes its socket.
func TestAgentDaemonises(t *testing.T) {
	if bins.buildErr != nil {
		t.Fatal(bins.buildErr)
	}
	run := testutil.ShortTempDir(t)
	env := append(xdgEnv(run, run), "XDG_RUNTIME_DIR="+run, "AGENT="+bins.agent)
	sh := func(script string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "sh", "-c", script)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
		return string(out)
	}
	out := sh(`eval "$("$AGENT")" >/dev/null && "$AGENT" list && echo "pid=$NOISESH_AGENT_PID sock=$NOISESH_AUTH_SOCK"`)
	var pid int
	var sock string
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(line, "pid="); ok {
			p, s, _ := strings.Cut(rest, " sock=")
			pid, _ = strconv.Atoi(p)
			sock = s
		}
	}
	if !strings.Contains(out, "the agent has no identities") || pid <= 1 {
		t.Fatalf("eval output:\n%s", out)
	}
	t.Cleanup(func() { syscall.Kill(pid, syscall.SIGKILL) })
	if want := filepath.Join(run, config.AppDir, agent.SocketName); sock != want {
		t.Fatalf("socket %q, want %q", sock, want)
	}
	// The daemon outlives the shell that started it and is in its own
	// session.
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("agent %d not running: %v", pid, err)
	}
	if sid, err := unix.Getsid(pid); err != nil || sid != pid {
		t.Fatalf("agent session %d, %v; want its own (%d)", sid, err, pid)
	}
	// A second start on the same socket fails instead of replacing it.
	cmd := exec.Command(bins.agent)
	cmd.Env = env
	if b, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("second agent started:\n%s", b)
	}
	sh(`NOISESH_AGENT_PID=` + strconv.Itoa(pid) + `; export NOISESH_AGENT_PID; eval "$("$AGENT" -k)" >/dev/null && test -z "$NOISESH_AGENT_PID"`)
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, err := os.Stat(sock)
		if syscall.Kill(pid, 0) != nil && os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agent still running or its socket left after -k")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// addClientKey adds the fixture's client identity to the agent and deletes
// the on-disk private key, so a successful connection must use the agent.
func addClientKey(t *testing.T, f *fixture, sock string) {
	t.Helper()
	idPath := filepath.Join(f.clientDat, config.AppDir, config.KeysDir, "id_"+strings.ToLower(f.proto.scheme))
	cmd := exec.Command(bins.agent, "add", idPath)
	cmd.Env = append(xdgEnv(f.clientCfg, f.clientDat), agent.EnvAuthSock+"="+sock)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("agent add: %v\n%s", err, out)
	}
	if err := os.Remove(idPath); err != nil {
		t.Fatal(err)
	}
}

func agentEnv(f *fixture, sock string) []string {
	return append(xdgEnv(f.clientCfg, f.clientDat), agent.EnvAuthSock+"="+sock)
}

func TestAgentHandshake(t *testing.T) {
	for _, proto := range []protoSpec{classical, pq} {
		t.Run(proto.scheme, func(t *testing.T) {
			f := start(t, transport.NameQUIC, proto)
			sock, _ := startAgent(t, f)
			addClientKey(t, f, sock)
			// No -i and no on-disk key: the connection must use the agent.
			r := f.run(nil, []string{agent.EnvAuthSock + "=" + sock}, bins.noisesh, "-o", "ControlMaster=no", f.dest(), "echo", "via-agent")
			if r.code != 0 || string(r.stdout) != "via-agent\n" {
				t.Fatalf("code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
			}
		})
	}
}

func TestAgentDeathIsCleanError(t *testing.T) {
	f := start(t, transport.NameQUIC, classical)
	sock, killAgent := startAgent(t, f)
	addClientKey(t, f, sock)
	killAgent()
	time.Sleep(300 * time.Millisecond)
	// The socket may linger after the process dies; the client dials it,
	// the handshake asks it for a static op, the dead socket fails, and
	// noisesh returns an error rather than hanging. (If the socket is
	// already gone, the client has no on-disk key either, also an error.)
	r := f.run(nil, []string{agent.EnvAuthSock + "=" + sock}, bins.noisesh, "-o", "ControlMaster=no", f.dest(), "true")
	if r.code == 0 {
		t.Fatalf("succeeded after the agent died: %q", r.stderr)
	}
}

var _ = keyfile.Fingerprint
