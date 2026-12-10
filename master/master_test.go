package master

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/internal/testutil"
	"github.com/katzenpost/noiseshell_go/session"
)

func TestSocketPath(t *testing.T) {
	a := SocketPath("/run/u/noisesh", "h:1", "u", "Noise_XX_x25519_ChaChaPoly_BLAKE2b")
	b := SocketPath("/run/u/noisesh", "h:1", "u", "Noise_XX_x25519_AESGCM_SHA256")
	c := SocketPath("/run/u/noisesh", "h:1", "v", "Noise_XX_x25519_ChaChaPoly_BLAKE2b")
	if a == b || a == c || !strings.HasPrefix(filepath.Base(a), SocketPrefix) || len(filepath.Base(a)) != len(SocketPrefix)+2*HashSize {
		t.Fatalf("%s %s %s", a, b, c)
	}
	if a != SocketPath("/run/u/noisesh", "h:1", "u", "Noise_XX_x25519_ChaChaPoly_BLAKE2b") {
		t.Fatal("not deterministic")
	}
}

// echoHandler stands in for the master's session: it echoes stdin to
// stdout, the command to stderr, resizes to stdout, and exits with 3.
func echoHandler(ctx context.Context, req Request, stdio session.Stdio, resize <-chan channel.Winch) (int, error) {
	stdio.Stderr.Write([]byte("cmd=" + req.Command + "\n"))
	if req.PTY != nil {
		stdio.Stderr.Write([]byte("pty=" + req.PTY.Term + "\n"))
	}
	go func() {
		for w := range resize {
			stdio.Stdout.Write([]byte("winch\n"))
			_ = w
		}
	}()
	io.Copy(stdio.Stdout, stdio.Stdin)
	return 3, nil
}

func TestPassFDsAndExit(t *testing.T) {
	dir := testutil.ShortTempDir(t)
	path := filepath.Join(dir, SocketPrefix+"x")
	srv, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx, echoHandler)
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != SocketMode {
		t.Fatalf("socket mode %v %v", st, err)
	}

	// Pipes stand in for the thin client's terminal.
	inR, inW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	cl, err := Connect(path)
	if err != nil {
		t.Fatal(err)
	}
	resize := make(chan channel.Winch, 1)
	done := make(chan int, 1)
	go func() {
		code, err := cl.Run(ctx, Request{Command: "cat", Env: []channel.Env{{Name: "A", Value: "1"}}, PTY: &channel.PTY{Term: "xterm", Cols: 1, Rows: 1}}, inR, outW, errW, resize)
		if err != nil {
			t.Error(err)
		}
		done <- code
	}()
	resize <- channel.Winch{Cols: 2, Rows: 2}
	inW.Write([]byte("typed\n"))
	time.Sleep(100 * time.Millisecond)
	inW.Close()
	code := <-done
	if code != 3 {
		t.Fatalf("code %d", code)
	}
	// The master closed its copies; ours go now so ReadAll sees EOF.
	outW.Close()
	errW.Close()
	out, _ := io.ReadAll(outR)
	errb, _ := io.ReadAll(errR)
	if !bytes.Contains(out, []byte("typed\n")) || !bytes.Contains(out, []byte("winch\n")) {
		t.Fatalf("stdout %q", out)
	}
	if string(errb) != "cmd=cat\npty=xterm\n" {
		t.Fatalf("stderr %q", errb)
	}
	// Idle once the session ended.
	wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
	defer wcancel()
	srv.Drain(wctx)
	if wctx.Err() != nil {
		t.Fatal("Drain did not return")
	}
	srv.Close()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("socket not unlinked on close")
	}
}

func TestStaleSocketAndInUse(t *testing.T) {
	dir := testutil.ShortTempDir(t)
	path := filepath.Join(dir, SocketPrefix+"stale")
	if _, err := Connect(path); !errors.Is(err, ErrNoMaster) {
		t.Fatalf("missing: %v", err)
	}
	// A socket file nothing listens on.
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	if _, err := os.Stat(path); err != nil {
		t.Fatal("stale socket did not survive")
	}
	if _, err := Connect(path); !errors.Is(err, ErrNoMaster) {
		t.Fatalf("stale: %v", err)
	}
	// Only Listen, holding the lock, removes a socket file.
	if _, err := os.Stat(path); err != nil {
		t.Fatal("Connect removed the socket file")
	}
	// Listen over the stale socket works; a second master is ErrInUse.
	srv, err := Listen(path)
	if err != nil {
		t.Fatalf("listen over stale: %v", err)
	}
	defer srv.Close()
	if _, err := Listen(path); !errors.Is(err, ErrInUse) {
		t.Fatalf("second master: %v", err)
	}
}

// echoStream is the master's "file channel" under test: an in-memory echo.
type echoStream struct {
	net.Conn
}

func TestFileBridge(t *testing.T) {
	dir := testutil.ShortTempDir(t)
	path := filepath.Join(dir, SocketPrefix+"f")
	srv, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Without OpenFile the request fails with a message.
	go srv.Serve(ctx, echoHandler)
	cl, err := Connect(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.File(ctx); err == nil || !strings.Contains(err.Error(), ErrNoFileChannel.Error()) {
		t.Fatalf("no OpenFile: %v", err)
	}
	// With it, bytes flow both ways until the client closes. (A second
	// master: OpenFile is set before Serve.)
	srv, err = Listen(filepath.Join(dir, SocketPrefix+"g"))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.OpenFile = func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		go io.Copy(b, b)
		return echoStream{a}, nil
	}
	go srv.Serve(ctx, echoHandler)
	cl, err = Connect(srv.Path())
	if err != nil {
		t.Fatal(err)
	}
	s, err := cl.File(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(s, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("%q %v", buf, err)
	}
	s.Close()
	wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
	defer wcancel()
	srv.Drain(wctx)
	if wctx.Err() != nil {
		t.Fatal("bridge did not end with the client")
	}
}
