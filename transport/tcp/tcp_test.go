package tcp

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/internal/testutil"
	"github.com/katzenpost/noiseshell_go/transport"
)

func roundTrip(t *testing.T, listenAddr string) {
	t.Helper()
	tr, err := New(transport.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l, err := tr.Listen(ctx, listenAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan transport.Conn, 1)
	go func() {
		c, err := l.Accept(ctx)
		if err != nil {
			t.Error(err)
			accepted <- nil
			return
		}
		accepted <- c
	}()
	c, err := tr.Dial(ctx, l.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s := <-accepted
	if s == nil {
		t.FailNow()
	}
	defer s.Close()
	if c.Binding() != nil || s.Binding() != nil {
		t.Fatal("tcp has no binding")
	}
	if c.Caps().RTTHint != RTTHint {
		t.Fatalf("caps %+v", c.Caps())
	}
	if _, ok := c.(transport.Multiplexed); ok {
		t.Fatal("tcp must not claim native streams")
	}
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(s, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("%q %v", buf, err)
	}
	if _, err := s.Write([]byte("world")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "world" {
		t.Fatalf("%q %v", buf, err)
	}
	if c.RemoteAddr() == "" {
		t.Fatal("remote addr")
	}
}

func TestTCPLoopback(t *testing.T) {
	roundTrip(t, "tcp:127.0.0.1:0")
}

func TestUnixSocket(t *testing.T) {
	roundTrip(t, SchemeUnix+filepath.Join(testutil.ShortTempDir(t), "s"))
}

func TestListenAddrCarriesScheme(t *testing.T) {
	tr, _ := New(transport.Options{})
	l, err := tr.Listen(context.Background(), "tcp:127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if !strings.HasPrefix(l.Addr(), SchemeTCP) || strings.HasSuffix(l.Addr(), ":0") {
		t.Fatalf("addr %q", l.Addr())
	}
}

func TestBadAddress(t *testing.T) {
	tr, _ := New(transport.Options{})
	if _, err := tr.Listen(context.Background(), "unix:"); err == nil {
		t.Fatal("empty unix path accepted")
	}
}

func TestAcceptHonoursContext(t *testing.T) {
	tr, _ := New(transport.Options{})
	l, err := tr.Listen(context.Background(), "tcp:127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := l.Accept(ctx); err != context.DeadlineExceeded {
		t.Fatalf("got %v", err)
	}
}

// TestAcceptCancelKeepsListener: cancelling one Accept stops that call
// only; the listener keeps accepting, and once it is closed no goroutine
// is left behind.
func TestAcceptCancelKeepsListener(t *testing.T) {
	before := runtime.NumGoroutine()
	tr, _ := New(transport.Options{})
	l, err := tr.Listen(context.Background(), "tcp:127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		if _, err := l.Accept(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("cancelled accept: %v", err)
		}
		cancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		if c, err := tr.Dial(ctx, l.Addr()); err == nil {
			c.Close()
		}
	}()
	c, err := l.Accept(ctx)
	if err != nil {
		t.Fatalf("accept after a cancelled accept: %v", err)
	}
	c.Close()
	l.Close()
	if _, err := l.Accept(ctx); err == nil {
		t.Fatal("accept on a closed listener")
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Fatalf("%d goroutines left behind", n-before)
	}
}

// Bind then ListenFile is Listen, for tcp and unix sockets; Unlink removes
// a unix socket's path after Bind, which Close no longer does.
func TestBindListenFileUnlink(t *testing.T) {
	tr, _ := New(transport.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sock := filepath.Join(testutil.ShortTempDir(t), "s")
	for _, addr := range []string{"tcp:127.0.0.1:0", "unix:" + sock} {
		f, err := tr.Bind(ctx, addr)
		if err != nil {
			t.Fatal(err)
		}
		l, err := tr.ListenFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(l.Addr(), addr[:5]) {
			t.Fatalf("addr %q for %q", l.Addr(), addr)
		}
		accepted := make(chan transport.Conn, 1)
		go func() {
			c, err := l.Accept(ctx)
			if err != nil {
				t.Error(err)
			}
			accepted <- c
		}()
		c, err := tr.Dial(ctx, l.Addr())
		if err != nil {
			t.Fatal(err)
		}
		s := <-accepted
		if s == nil {
			t.FailNow()
		}
		c.Write([]byte("x"))
		buf := make([]byte, 1)
		if _, err := io.ReadFull(s, buf); err != nil || buf[0] != 'x' {
			t.Fatalf("%q %v", buf, err)
		}
		c.Close()
		s.Close()
		l.Close()
	}
	// The unix socket file survives Close and goes with Unlink.
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("socket file removed by Close: %v", err)
	}
	if err := Unlink("unix:" + sock); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sock); err == nil {
		t.Fatal("Unlink left the socket file")
	}
	if err := Unlink("tcp:127.0.0.1:1"); err != nil {
		t.Fatalf("Unlink of a tcp address: %v", err)
	}
	// A datagram socket is refused.
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	uf, _ := udp.(*net.UDPConn).File()
	udp.Close()
	if _, err := tr.ListenFile(uf); err == nil {
		t.Fatal("udp socket accepted")
	}
}
