package e2e

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/transport"
)

// startAgent runs noisesh-agent on its own short socket (a unix path must
// fit sun_path, so not the long test temp dirs) and returns it once the
// agent is listening.
func startAgent(t *testing.T, f *fixture) (sock string, kill func()) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "nsagent")
	if err != nil {
		t.Fatal(err)
	}
	sock = filepath.Join(dir, "agent.sock")
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bins.agent)
	cmd.Env = append(xdgEnv(f.clientCfg, f.clientDat), agent.EnvAuthSock+"="+sock)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); cmd.Wait(); os.RemoveAll(dir) })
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
