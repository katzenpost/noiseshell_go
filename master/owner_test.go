package master

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/katzenpost/noiseshell_go/internal/testutil"
)

// TestConcurrentListen: masters starting at once for the same tuple over a
// stale socket: one wins, every other gets ErrInUse, and the winner serves thin clients.
func TestConcurrentListen(t *testing.T) {
	path := filepath.Join(testutil.ShortTempDir(t), SocketPrefix+"race")
	for round := range 50 {
		const n = 8
		// A stale socket file from a master that died: every starter
		// finds the address in use and nothing answering.
		if l, err := net.Listen("unix", path); err == nil {
			l.(*net.UnixListener).SetUnlinkOnClose(false)
			l.Close()
		}
		var (
			wg   sync.WaitGroup
			mu   sync.Mutex
			won  []*Server
			lost int
		)
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s, err := Listen(path)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					won = append(won, s)
				case errors.Is(err, ErrInUse):
					lost++
				default:
					t.Errorf("listen: %v", err)
				}
			}()
		}
		wg.Wait()
		if len(won) != 1 || lost != n-1 {
			t.Fatalf("round %d: %d masters, %d in use", round, len(won), lost)
		}
		c, err := Connect(path)
		if err != nil {
			t.Fatalf("round %d: thin client: %v", round, err)
		}
		c.c.Close()
		won[0].Close()
	}
}

// TestLiveForeignSocketKept: a socket something else listens on is never
// unlinked by Listen, even with the lock free.
func TestLiveForeignSocketKept(t *testing.T) {
	path := filepath.Join(testutil.ShortTempDir(t), SocketPrefix+"foreign")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := Listen(path); !errors.Is(err, ErrInUse) {
		t.Fatalf("listen over a live socket: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("live socket removed")
	}
}

// TestConnectChecksPeerUID: a master socket held by another uid is never
// used. The uid comparison is exercised by pretending ours differs.
func TestConnectChecksPeerUID(t *testing.T) {
	path := filepath.Join(testutil.ShortTempDir(t), SocketPrefix+"uid")
	srv, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ownUID = func() int { return os.Getuid() + 1 }
	defer func() { ownUID = os.Getuid }()
	if _, err := Connect(path); !errors.Is(err, ErrForeignMaster) {
		t.Fatalf("connect to another uid's socket: %v", err)
	}
}

// TestNoLockFileLeft: Close removes the lock file with the socket, and a
// new master can start right after.
func TestNoLockFileLeft(t *testing.T) {
	dir := testutil.ShortTempDir(t)
	path := filepath.Join(dir, SocketPrefix+"clean")
	for range 3 {
		s, err := Listen(path)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("left behind: %v", ents)
	}
}
