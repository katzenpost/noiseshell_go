package socks

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/socks/sockstest"
	"github.com/katzenpost/noiseshell_go/transport/tcp"
)

// TorSocksEnv names a running Tor's SOCKS port (host:port) for the
// optional live test.
const TorSocksEnv = "NOISESH_TEST_TOR_SOCKS"

// echoServer returns a tcp transport listener that echoes one connection.
func echoServer(t *testing.T) transport.Listener {
	t.Helper()
	tr, _ := tcp.New(transport.Options{})
	l, err := tr.Listen(context.Background(), "tcp:127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept(context.Background())
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()
	return l
}

func TestDialThroughProxyByHostName(t *testing.T) {
	l := echoServer(t)
	echoAddr := strings.TrimPrefix(l.Addr(), tcp.SchemeTCP)
	px, err := sockstest.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()
	// The destination is an onion-style name the proxy resolves; the
	// client must not try to resolve it.
	px.Resolve = func(dest string) string { return echoAddr }
	tr, err := New(transport.Options{Proxy: px.URL()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := tr.Dial(ctx, "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz.onion:7447")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Binding() != nil || c.Caps().RTTHint != RTTHint {
		t.Fatalf("binding %v caps %+v", c.Binding(), c.Caps())
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("%q %v", buf, err)
	}
	d := px.Destinations()
	if len(d) != 1 || !strings.HasSuffix(d[0], ".onion:7447") {
		t.Fatalf("proxy saw %v", d)
	}
}

func TestBadProxyAndNoListen(t *testing.T) {
	for _, p := range []string{"", "http://x:1", "socks5://", "socks4://x:1", "socks5://x:1/path"} {
		if _, err := New(transport.Options{Proxy: p}); !errors.Is(err, ErrProxy) {
			t.Errorf("%q: %v", p, err)
		}
	}
	tr, err := New(transport.Options{Proxy: "socks5://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Listen(context.Background(), "tcp:127.0.0.1:0"); !errors.Is(err, ErrNoListener) {
		t.Fatalf("listen: %v", err)
	}
	if _, err := tr.Dial(context.Background(), "no-port"); err == nil {
		t.Fatal("destination without port accepted")
	}
}

// TestTor dials check.torproject.org through a real Tor when
// NOISESH_TEST_TOR_SOCKS is set.
func TestTor(t *testing.T) {
	addr := os.Getenv(TorSocksEnv)
	if addr == "" {
		t.Skipf("%s unset", TorSocksEnv)
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		t.Fatalf("%s: %v", TorSocksEnv, err)
	}
	tr, err := New(transport.Options{Proxy: "socks5://" + addr})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c, err := tr.Dial(ctx, "check.torproject.org:80")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := c.Write([]byte("HEAD / HTTP/1.0\r\nHost: check.torproject.org\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 12)
	if _, err := io.ReadFull(c, buf); err != nil || !strings.HasPrefix(string(buf), "HTTP/1.") {
		t.Fatalf("%q %v", buf, err)
	}
}
