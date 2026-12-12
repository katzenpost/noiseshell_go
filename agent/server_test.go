package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/internal/testutil"
)

// shortSock is an agent socket path short enough for sun_path on macOS.
func shortSock(t *testing.T) string {
	return filepath.Join(testutil.ShortTempDir(t), SocketName)
}

// listRaw sends a list request on a bare connection and reports whether
// a reply came back before deadline.
func listRaw(c net.Conn, deadline time.Duration) error {
	c.SetDeadline(time.Now().Add(deadline))
	if err := writeMessage(c, &request{Op: opList}); err != nil {
		return err
	}
	var resp response
	return readMessage(c, &resp)
}

// TestConcurrentListen: agents starting at once over a stale socket file:
// exactly one wins and every other is refused, so no agent ever unlinks
// the socket another just bound.
func TestConcurrentListen(t *testing.T) {
	path := shortSock(t)
	for round := range 50 {
		const n = 8
		if l, err := net.Listen("unix", path); err == nil {
			l.(*net.UnixListener).SetUnlinkOnClose(false)
			l.Close()
		}
		var (
			wg  sync.WaitGroup
			mu  sync.Mutex
			won []*Server
		)
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s, err := Listen(path, NewStore(nil), nil)
				if err != nil {
					return
				}
				mu.Lock()
				won = append(won, s)
				mu.Unlock()
			}()
		}
		wg.Wait()
		if len(won) != 1 {
			t.Fatalf("round %d: %d agents own %s", round, len(won), path)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { won[0].Serve(ctx); close(done) }()
		c, err := Dial(path)
		if err != nil {
			t.Fatalf("round %d: dial the winner: %v", round, err)
		}
		if _, err := c.List(); err != nil {
			t.Fatalf("round %d: list: %v", round, err)
		}
		c.Close()
		cancel()
		<-done
	}
}

// TestLiveAgentKept: a second agent on a live socket is refused and the
// first keeps its socket.
func TestLiveAgentKept(t *testing.T) {
	path := shortSock(t)
	first, err := Listen(path, NewStore(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go first.Serve(ctx)
	if _, err := Listen(path, NewStore(nil), nil); !errors.Is(err, ErrAgentRunning) {
		t.Fatalf("second agent: %v", err)
	}
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.List(); err != nil {
		t.Fatalf("first agent lost its socket: %v", err)
	}
}

// serveAt starts an agent on a fresh short socket.
func serveAt(t *testing.T) string {
	t.Helper()
	path := shortSock(t)
	srv, err := Listen(path, NewStore(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go srv.Serve(ctx)
	return path
}

// TestServerRefusesForeignPeer: the agent answers no connection whose
// peer is not its own uid, even one the client side would accept. The
// comparison is exercised by making the agent expect another uid
// (SO_PEERCRED on Linux, LOCAL_PEERCRED on FreeBSD and macOS).
func TestServerRefusesForeignPeer(t *testing.T) {
	ownUID = func() int { return os.Getuid() + 1 }
	path := serveAt(t) // the agent captures the faked uid at Listen
	ownUID = os.Getuid
	// The client's check passes (the agent is us), unless the agent has
	// already hung up on it: macOS then fails LOCAL_PEERCRED with
	// ENOTCONN, where Linux and FreeBSD still answer. Either way the agent
	// refused.
	c, err := Dial(path)
	switch {
	case err == nil:
		defer c.Close()
		if _, err := c.List(); err == nil {
			t.Fatal("agent answered a peer of another uid")
		}
	case !errors.Is(err, syscall.ENOTCONN):
		t.Fatalf("client refused its own agent: %v", err)
	}
	raw, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err := listRaw(raw, 5*time.Second); err == nil {
		t.Fatal("agent answered a raw peer of another uid")
	}
}

// TestClientRefusesForeignAgent: the client never talks to an agent
// socket whose process is not its own uid, though that agent would serve
// it.
func TestClientRefusesForeignAgent(t *testing.T) {
	path := serveAt(t)
	ownUID = func() int { return os.Getuid() + 1 }
	defer func() { ownUID = os.Getuid }()
	if _, err := Dial(path); !errors.Is(err, ErrForeignAgent) {
		t.Fatalf("client dialed a foreign agent: %v", err)
	}
	if _, err := AgentPID(path); !errors.Is(err, ErrForeignAgent) {
		t.Fatalf("AgentPID of a foreign agent: %v", err)
	}
}

// TestAgentPID: the pid the kernel reports for the agent socket's peer.
func TestAgentPID(t *testing.T) {
	path := serveAt(t)
	pid, err := AgentPID(path)
	if err != nil || pid != os.Getpid() {
		t.Fatalf("AgentPID %d, %v; want %d", pid, err, os.Getpid())
	}
	if _, err := AgentPID(path + ".none"); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("AgentPID with no agent: %v", err)
	}
}

// TestConnectionCap: at most MaxConns clients are served at once; one
// more is closed unanswered, and a slot frees when a client leaves.
func TestConnectionCap(t *testing.T) {
	path := shortSock(t)
	srv, err := Listen(path, NewStore(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx)
	conns := make([]net.Conn, 0, MaxConns)
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := range MaxConns {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		if err := listRaw(c, 5*time.Second); err != nil {
			t.Fatalf("client %d: %v", i, err)
		}
	}
	extra, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := listRaw(extra, 5*time.Second); err == nil {
		t.Fatal("served a client past MaxConns")
	}
	extra.Close()
	conns[0].Close()
	conns = conns[1:]
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		err = listRaw(c, 5*time.Second)
		c.Close()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no slot freed after a client left")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestFrameCap: a length prefix past MaxMessage ends the connection
// before any body is read or allocated.
func TestFrameCap(t *testing.T) {
	path := shortSock(t)
	srv, err := Listen(path, NewStore(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx)
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], MaxMessage+1)
	c.Write(hdr[:])
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("oversized frame: read %d, %v", n, err)
	}
}
