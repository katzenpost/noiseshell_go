package forward

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/channel"
)

const (
	// blackhole is TEST-NET-1 (RFC 5737): a connect there never answers.
	blackholeHost = "192.0.2.1"
	blackholePort = 9
	// promptOpen bounds an open that must not wait behind another's
	// connect; ConnectTimeout is far longer.
	promptOpen     = 5 * time.Second
	settleInterval = 200 * time.Millisecond
	ioDeadline     = 5 * time.Second
)

// -D keeps TCP half-close: after the target sends and closes its side,
// the SOCKS client can still send, as with -L.
func TestSocksKeepsHalfClose(t *testing.T) {
	ma, mb := muxPair(t)
	cx := ctx(t)
	serveServer(cx, mb, Policy{AllowLocal: true})
	tl := listen(t)
	const greeting, upload = "hello", "upload"
	got := make(chan string, 1)
	go func() {
		c, err := tl.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte(greeting))
		c.(*net.TCPConn).CloseWrite()
		b, _ := io.ReadAll(c)
		got <- string(b)
	}()
	host, port := splitOrigin(tl.Addr())
	l := listen(t)
	go ListenLocal(cx, ma, l, Spec{Dynamic: true, Host: host, Port: port}, nil)
	c := socksConnect(t, l.Addr().String(), host, port)
	defer c.Close()
	c.SetDeadline(time.Now().Add(ioDeadline))
	if b, err := io.ReadAll(c); err != nil || string(b) != greeting {
		t.Fatalf("read %q, %v; want %q", b, err, greeting)
	}
	if _, err := c.Write([]byte(upload)); err != nil {
		t.Fatal(err)
	}
	c.CloseWrite()
	select {
	case s := <-got:
		if s != upload {
			t.Fatalf("target got %q after its half-close, want %q", s, upload)
		}
	case <-time.After(ioDeadline):
		t.Fatal("target got nothing")
	}
}

// A forward whose connection dies while its local side is idle ends, and
// ListenLocal returns on cancel.
func TestBridgeEndsWhenMuxDies(t *testing.T) {
	ma, mb := muxPair(t)
	cx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveServer(cx, mb, Policy{AllowLocal: true})
	host, port := echoServer(t)
	l := listen(t)
	done := make(chan error, 1)
	go func() { done <- ListenLocal(cx, ma, l, Spec{Host: host, Port: port}, nil) }()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("x"))
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	mb.Close()
	time.Sleep(settleInterval)
	cancel()
	select {
	case <-done:
	case <-time.After(promptOpen):
		t.Fatal("ListenLocal still blocked after the connection died and ctx was cancelled")
	}
}

// A direct_tcp connect that hangs does not hold up other opens.
func TestSlowConnectDoesNotStallOpens(t *testing.T) {
	ma, mb := muxPair(t)
	cx := ctx(t)
	serveServer(cx, mb, Policy{AllowLocal: true})
	host, port := echoServer(t)
	p1, _ := Marshal(&DirectTCP{Host: blackholeHost, Port: blackholePort})
	go ma.Open(cx, channel.TypeDirectTCP, p1)
	time.Sleep(settleInterval)
	p2, _ := Marshal(&DirectTCP{Host: host, Port: port})
	ocx, cancel := context.WithTimeout(cx, promptOpen)
	defer cancel()
	ch, err := ma.Open(ocx, channel.TypeDirectTCP, p2)
	if err != nil {
		t.Fatalf("open behind a hanging connect: %v", err)
	}
	ch.Close()
}

// flakyListener fails its first Accept with a transient error (EMFILE,
// say), then reports closed.
type flakyListener struct {
	net.Listener
	calls int
}

func (f *flakyListener) Accept() (net.Conn, error) {
	f.calls++
	if f.calls == 1 {
		return nil, errTransient
	}
	return nil, net.ErrClosed
}

var errTransient = errors.New("accept: too many open files")

// A -R listener keeps accepting after a transient error rather than
// leaving its port bound and unserved.
func TestRemoteListenerSurvivesAcceptError(t *testing.T) {
	ma, _ := muxPair(t)
	fl := &flakyListener{Listener: listen(t)}
	s := NewServer(Policy{AllowRemote: true}, nil)
	done := make(chan struct{})
	go func() {
		s.accept(ctx(t), ma, &remoteListener{l: fl})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(promptOpen):
		t.Fatal("accept did not return after the listener closed")
	}
	if fl.calls < 2 {
		t.Fatalf("Accept called %d times: gave up on a transient error", fl.calls)
	}
}
