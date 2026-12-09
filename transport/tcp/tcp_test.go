package tcp

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	roundTrip(t, SchemeUnix+filepath.Join(t.TempDir(), "s"))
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
