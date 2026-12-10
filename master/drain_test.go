package master

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/internal/testutil"
	"github.com/katzenpost/noiseshell_go/session"
)

// runThin runs a thin client's request on pipes and reports its error.
func runThin(t *testing.T, ctx context.Context, path string) <-chan error {
	t.Helper()
	inR, inW, _ := os.Pipe()
	_, outW, _ := os.Pipe()
	_, errW, _ := os.Pipe()
	t.Cleanup(func() { inW.Close(); outW.Close(); errW.Close() })
	cl, err := Connect(path)
	if err != nil {
		t.Fatal(err)
	}
	res := make(chan error, 1)
	go func() {
		_, err := cl.Run(ctx, Request{Command: "x"}, inR, outW, errW, nil)
		res <- err
	}()
	return res
}

func countingHandler(n *atomic.Int32) Handler {
	return func(ctx context.Context, req Request, stdio session.Stdio, resize <-chan channel.Winch) (int, error) {
		n.Add(1)
		return 0, nil
	}
}

func wantNotAccepted(t *testing.T, res <-chan error) {
	t.Helper()
	select {
	case err := <-res:
		if !errors.Is(err, ErrNotAccepted) {
			t.Fatalf("thin client: %v, want ErrNotAccepted (it must fall back to a direct connection)", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("thin client still waiting after the master drained")
	}
}

// TestDrainRefusesQueuedClient replays TLC's counterexample to
// NoSpuriousFailure (models/tla_plus/master): a thin client connects while the
// primary's session ends, before the master accepts it; the master drains
// (nothing counted) and closes. The client must learn that its request
// was never taken, so it can connect directly, rather than fail with
// "connection lost".
func TestDrainRefusesQueuedClient(t *testing.T) {
	path := filepath.Join(testutil.ShortTempDir(t), SocketPrefix+"q")
	srv, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res := runThin(t, ctx, path) // queued: Serve is not accepting yet
	srv.Drain(ctx)
	srv.Close()
	wantNotAccepted(t, res)
}

// TestDrainRefusesUncountedClient is the second path to the same
// violation: Serve's accept returned but the connection was not yet
// counted when the master drained. It must be hung up on, not served on a
// connection about to close.
func TestDrainRefusesUncountedClient(t *testing.T) {
	path := filepath.Join(testutil.ShortTempDir(t), SocketPrefix+"u")
	srv, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	accepted, release := make(chan struct{}), make(chan struct{})
	srv.afterAccept = func() {
		close(accepted)
		<-release
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var ran atomic.Int32
	go srv.Serve(ctx, countingHandler(&ran))
	res := runThin(t, ctx, path)
	<-accepted
	drained := make(chan struct{})
	go func() {
		srv.Drain(ctx)
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(10 * time.Second):
		t.Fatal("Drain waited for a connection it had not counted")
	}
	close(release)
	wantNotAccepted(t, res)
	srv.Close()
	if n := ran.Load(); n != 0 {
		t.Fatalf("the handler ran %d times after the master drained", n)
	}
}

// TestDrainWaitsForAccepted: a request accepted before the drain runs to
// its end; Drain returns only after it.
func TestDrainWaitsForAccepted(t *testing.T) {
	path := filepath.Join(testutil.ShortTempDir(t), SocketPrefix+"w")
	srv, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, finish := make(chan struct{}), make(chan struct{})
	go srv.Serve(ctx, func(ctx context.Context, req Request, stdio session.Stdio, resize <-chan channel.Winch) (int, error) {
		close(started)
		<-finish
		return 7, nil
	})
	res := runThin(t, ctx, path)
	<-started
	drained := make(chan struct{})
	go func() {
		srv.Drain(ctx)
		close(drained)
	}()
	select {
	case <-drained:
		t.Fatal("Drain returned with a session running")
	case <-time.After(100 * time.Millisecond):
	}
	close(finish)
	if err := <-res; err != nil {
		t.Fatalf("accepted session: %v", err)
	}
	<-drained
	// A client arriving now falls back: the socket is gone.
	if _, err := Connect(path); !errors.Is(err, ErrNoMaster) {
		t.Fatalf("connect after drain: %v, want ErrNoMaster", err)
	}
}
