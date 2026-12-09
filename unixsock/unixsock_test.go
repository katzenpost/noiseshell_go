package unixsock

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/katzenpost/noiseshell_go/internal/testutil"
)

const testMode = 0o600

// staleSocket leaves a socket file nothing listens on, as an owner that
// died does.
func staleSocket(t *testing.T, path string) {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
}

// TestConcurrentListen: listeners starting at once over a stale socket:
// exactly one wins, every other gets ErrInUse, and the winner's socket is
// the one at the path.
func TestConcurrentListen(t *testing.T) {
	path := filepath.Join(testutil.ShortTempDir(t), "s")
	for round := range 50 {
		const n = 8
		staleSocket(t, path)
		var (
			wg   sync.WaitGroup
			mu   sync.Mutex
			won  []*Listener
			lost int
		)
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				l, err := Listen(path, testMode)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					won = append(won, l)
				case errors.Is(err, ErrInUse):
					lost++
				default:
					t.Errorf("listen: %v", err)
				}
			}()
		}
		wg.Wait()
		if len(won) != 1 || lost != n-1 {
			t.Fatalf("round %d: %d owners, %d in use", round, len(won), lost)
		}
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatalf("round %d: dial the winner: %v", round, err)
		}
		c.Close()
		won[0].Close()
	}
}

// TestLiveForeignSocketKept: a socket something else listens on is never
// unlinked, even with the lock free.
func TestLiveForeignSocketKept(t *testing.T) {
	path := filepath.Join(testutil.ShortTempDir(t), "f")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := Listen(path, testMode); !errors.Is(err, ErrInUse) {
		t.Fatalf("listen over a live socket: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("live socket removed")
	}
}

// TestNonSocketKept: a regular file at the path is an error, not removed.
func TestNonSocketKept(t *testing.T) {
	path := filepath.Join(testutil.ShortTempDir(t), "r")
	if err := os.WriteFile(path, nil, testMode); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path, testMode); err == nil {
		t.Fatal("listened over a regular file")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("regular file removed")
	}
}

// TestNoLockFileLeft: Close removes the lock file with the socket, the
// socket has the requested mode, and a new owner can start right after.
func TestNoLockFileLeft(t *testing.T) {
	dir := testutil.ShortTempDir(t)
	path := filepath.Join(dir, "c")
	for range 3 {
		l, err := Listen(path, testMode)
		if err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != testMode {
			t.Fatalf("socket mode %v, %v", st.Mode(), err)
		}
		l.Close()
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("left behind: %v", ents)
	}
}

// TestCheckPeer: our own uid passes, any other is ErrForeignPeer.
func TestCheckPeer(t *testing.T) {
	path := filepath.Join(testutil.ShortTempDir(t), "p")
	l, err := Listen(path, testMode)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			defer c.Close()
			c.Read(make([]byte, 1))
		}
	}()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	uc := c.(*net.UnixConn)
	if err := CheckPeer(uc, os.Getuid()); err != nil {
		t.Fatalf("own uid: %v", err)
	}
	if err := CheckPeer(uc, os.Getuid()+1); !errors.Is(err, ErrForeignPeer) {
		t.Fatalf("other uid: %v", err)
	}
}

// TestPeerCred: the kernel reports the peer's uid and pid; both ends are
// this process here.
func TestPeerCred(t *testing.T) {
	path := filepath.Join(testutil.ShortTempDir(t), "c")
	l, err := Listen(path, testMode)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan *net.UnixConn, 1)
	go func() {
		c, err := l.AcceptUnix()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- c
	}()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	srv := <-accepted
	if srv == nil {
		t.Fatal("accept failed")
	}
	defer srv.Close()
	for name, conn := range map[string]*net.UnixConn{"client": c.(*net.UnixConn), "server": srv} {
		cred, err := PeerCred(conn)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if cred.UID != os.Getuid() || cred.PID != os.Getpid() {
			t.Fatalf("%s: peer %+v, want uid %d pid %d", name, cred, os.Getuid(), os.Getpid())
		}
	}
}
