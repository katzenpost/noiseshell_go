package forward

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/mux/inbandmux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/socks"
)

var xxInst = protocol.Instance{Kind: protocol.KindNoise, NIKE: "x25519", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}

type pipeConn struct{ net.Conn }

func (p *pipeConn) Caps() transport.Caps { return transport.Caps{RTTHint: time.Millisecond} }
func (p *pipeConn) Binding() []byte      { return nil }
func (p *pipeConn) RemoteAddr() string   { return "pipe" }

func static(t *testing.T) noise.StaticKey {
	t.Helper()
	k, err := keyfile.Generate(keyfile.KindNIKE, "x25519", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := agent.SoftKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// muxPair is a client mux and a server mux over an in-band multiplexer.
func muxPair(t *testing.T) (client, server mux.Mux) {
	t.Helper()
	a, b := net.Pipe()
	ca, cb := &pipeConn{a}, &pipeConn{b}
	ini, err := noise.Initiator(xxInst, static(t), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := noise.Responder(xxInst, static(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan *noise.Session, 1)
	go func() {
		s, _, err := noise.Run(res, cb, nil)
		if err != nil {
			t.Error(err)
		}
		done <- s
	}()
	si, _, err := noise.Run(ini, ca, nil)
	if err != nil {
		t.Fatal(err)
	}
	sr := <-done
	ma, mb := inbandmux.New(ca, si), inbandmux.New(cb, sr)
	t.Cleanup(func() { ma.Close(); mb.Close() })
	return ma, mb
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return c
}

// echoServer echoes until the client half-closes, then half-closes too.
func echoServer(t *testing.T) (host string, port uint32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.(*net.TCPConn).CloseWrite()
				time.Sleep(50 * time.Millisecond)
				c.Close()
			}()
		}
	}()
	return splitOrigin(l.Addr())
}

// serveServer runs the server side on m: direct_tcp opens and globals.
func serveServer(cx context.Context, m mux.Mux, pol Policy) *Server {
	s := NewServer(pol, nil)
	go s.ServeGlobals(cx, m)
	go func() {
		for {
			in, err := m.Accept(cx)
			if err != nil {
				return
			}
			if in.Type() == channel.TypeDirectTCP {
				s.OpenDirect(in)
			} else {
				in.Reject(mux.OpenErrUnknownType, in.Type())
			}
		}
	}()
	return s
}

// serveClient accepts the server's forwarded_tcp opens on the client.
func serveClient(cx context.Context, m mux.Mux, fw *Forwards) {
	go func() {
		for {
			in, err := m.Accept(cx)
			if err != nil {
				return
			}
			if in.Type() == channel.TypeForwardedTCP {
				fw.Open(in)
			} else {
				in.Reject(mux.OpenErrUnknownType, in.Type())
			}
		}
	}()
}

// roundTrip writes payload to addr, half-closes, and expects the echo and
// then EOF: half-close propagates in both directions.
func roundTrip(t *testing.T, addr string, payload []byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	go func() {
		c.Write(payload)
		c.(*net.TCPConn).CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("echo: %d of %d bytes, %v", len(got), len(payload), err)
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestLocalForward(t *testing.T) {
	ma, mb := muxPair(t)
	cx := ctx(t)
	serveServer(cx, mb, Policy{AllowLocal: true})
	host, port := echoServer(t)
	l := listen(t)
	go ListenLocal(cx, ma, l, Spec{Host: host, Port: port}, nil)
	roundTrip(t, l.Addr().String(), bytes.Repeat([]byte("local forward "), 100000))
	roundTrip(t, l.Addr().String(), []byte("again"))
	// Two connections at once share the mux.
	done := make(chan struct{}, 2)
	for i := 0; i < 2; i++ {
		go func() {
			roundTrip(t, l.Addr().String(), bytes.Repeat([]byte{byte(i)}, 300000))
			done <- struct{}{}
		}()
	}
	<-done
	<-done
	// A destination that refuses: the local connection closes with no data.
	l2 := listen(t)
	go ListenLocal(cx, ma, l2, Spec{Host: "127.0.0.1", Port: 1}, nil)
	c, err := net.Dial("tcp", l2.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("refused destination: %d %v", n, err)
	}
}

func TestLocalForwardDenied(t *testing.T) {
	ma, mb := muxPair(t)
	cx := ctx(t)
	serveServer(cx, mb, Policy{AllowLocal: false, AllowRemote: true})
	host, port := echoServer(t)
	l := listen(t)
	go ListenLocal(cx, ma, l, Spec{Host: host, Port: port}, nil)
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("denied forward delivered data: %d %v", n, err)
	}
	// The channel open itself is refused with OpenErrRefused.
	params, _ := Marshal(&DirectTCP{Host: host, Port: port})
	_, err = ma.Open(cx, channel.TypeDirectTCP, params)
	var oe *mux.OpenError
	if !errors.As(err, &oe) || oe.Code != mux.OpenErrRefused || oe.Msg != rejectNotAllowed {
		t.Fatalf("open: %v", err)
	}
}

func TestDynamicForward(t *testing.T) {
	ma, mb := muxPair(t)
	cx := ctx(t)
	serveServer(cx, mb, Policy{AllowLocal: true})
	host, port := echoServer(t)
	l := listen(t)
	go ListenLocal(cx, ma, l, Spec{Dynamic: true}, nil)
	// A SOCKS5 CONNECT by hand (so the connection can half-close), then
	// the echo with half-close propagation.
	c := socksConnect(t, l.Addr().String(), host, port)
	payload := bytes.Repeat([]byte("dynamic "), 50000)
	go func() {
		c.Write(payload)
		c.CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("socks echo: %d bytes %v", len(got), err)
	}
	// The socks transport is a SOCKS5 client too: a refused destination
	// surfaces as a SOCKS failure, a bad handshake as a closed connection.
	tr, err := socks.New(transport.Options{Proxy: "socks5://" + l.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	if c2, err := tr.Dial(cx, ListenAddrDial(host, port)); err != nil {
		t.Fatalf("socks transport dial: %v", err)
	} else {
		c2.Close()
	}
	if _, err := tr.Dial(cx, "127.0.0.1:1"); err == nil {
		t.Fatal("connect to a closed port succeeded")
	}
	raw, _ := net.Dial("tcp", l.Addr().String())
	raw.Write([]byte{4, 1, 0})
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := raw.Read(make([]byte, 2)); err == nil {
		t.Fatal("socks4 accepted")
	}
}

func TestRemoteForward(t *testing.T) {
	ma, mb := muxPair(t)
	cx := ctx(t)
	serveServer(cx, mb, Policy{AllowLocal: true, AllowRemote: true})
	host, port := echoServer(t)
	fw := NewForwards()
	serveClient(cx, ma, fw)
	// Port 0: the server allocates and reports it.
	sp := Spec{BindAddr: "", BindPort: 0, Host: host, Port: port}
	got, err := Remote(cx, ma, sp)
	if err != nil || got == 0 {
		t.Fatalf("remote: %d %v", got, err)
	}
	fw.Add(sp.BindAddr, got, sp)
	roundTrip(t, ListenAddrDial("127.0.0.1", got), bytes.Repeat([]byte("remote forward "), 100000))
	// A forwarded_tcp for an address the client did not ask for is refused.
	params, _ := Marshal(&ForwardedTCP{BindAddr: "nope", BindPort: 1})
	if _, err := mb.Open(cx, channel.TypeForwardedTCP, params); err == nil {
		t.Fatal("unknown forward accepted")
	}
	// Cancel: the listener closes; a second cancel fails.
	if err := CancelRemote(cx, ma, sp.BindAddr, got); err != nil {
		t.Fatal(err)
	}
	if _, err := net.DialTimeout("tcp", ListenAddrDial("127.0.0.1", got), time.Second); err == nil {
		t.Fatal("listener survived cancel")
	}
	if err := CancelRemote(cx, ma, sp.BindAddr, got); err == nil {
		t.Fatal("second cancel succeeded")
	}
	// A fixed port, then the same port again fails (in use).
	l := listen(t)
	_, fixed := splitOrigin(l.Addr())
	l.Close()
	sp2 := Spec{BindAddr: "localhost", BindPort: fixed, Host: host, Port: port}
	if got, err := Remote(cx, ma, sp2); err != nil || got != fixed {
		t.Fatalf("fixed port: %d %v", got, err)
	}
	if _, err := Remote(cx, ma, sp2); !errors.Is(err, ErrRemoteRefused) {
		t.Fatalf("duplicate: %v", err)
	}
	// GatewayPorts off: a wildcard bind lands on loopback.
	sp3 := Spec{BindAddr: "*", BindPort: 0, Host: host, Port: port}
	got3, err := Remote(cx, ma, sp3)
	if err != nil {
		t.Fatal(err)
	}
	fw.Add(sp3.BindAddr, got3, sp3)
	roundTrip(t, ListenAddrDial("127.0.0.1", got3), []byte("via loopback"))
}

func TestRemoteForwardDenied(t *testing.T) {
	ma, mb := muxPair(t)
	cx := ctx(t)
	serveServer(cx, mb, Policy{AllowLocal: true, AllowRemote: false})
	if _, err := Remote(cx, ma, Spec{Host: "h", Port: 1}); !errors.Is(err, ErrRemoteRefused) {
		t.Fatalf("denied: %v", err)
	}
	// Unknown globals are answered false, not ignored.
	if ok, _, err := ma.Global(cx, "bogus", nil); err != nil || ok {
		t.Fatalf("bogus global: %v %v", ok, err)
	}
}

func TestSpecs(t *testing.T) {
	for _, c := range []struct {
		in   string
		want Spec
	}{
		{"8080:localhost:80", Spec{BindAddr: "", BindPort: 8080, Host: "localhost", Port: 80}},
		{"127.0.0.1:8080:localhost:80", Spec{BindAddr: "127.0.0.1", BindPort: 8080, Host: "localhost", Port: 80}},
		{"*:8080:db:5432", Spec{BindAddr: "*", BindPort: 8080, Host: "db", Port: 5432}},
		{"[::1]:9000:[fe80::1]:22", Spec{BindAddr: "::1", BindPort: 9000, Host: "fe80::1", Port: 22}},
		{"0:localhost:22", Spec{BindAddr: "", BindPort: 0, Host: "localhost", Port: 22}},
		{"8080/localhost/80", Spec{BindAddr: "", BindPort: 8080, Host: "localhost", Port: 80}},
	} {
		got, err := ParseLocal(c.in)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: %+v %v", c.in, got, err)
		}
	}
	for _, bad := range []string{"", "80", "a:b:c:d", "8080:localhost", "8080:localhost:0", "8080::80", "70000:h:1", "8080:h:1:extra"} {
		if _, err := ParseLocal(bad); !errors.Is(err, ErrSpec) {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
	for _, c := range []struct {
		in   string
		want Spec
	}{
		{"1080", Spec{BindPort: 1080, Dynamic: true}},
		{"127.0.0.1:1080", Spec{BindAddr: "127.0.0.1", BindPort: 1080, Dynamic: true}},
		{"[::1]:1080", Spec{BindAddr: "::1", BindPort: 1080, Dynamic: true}},
	} {
		got, err := ParseDynamic(c.in)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: %+v %v", c.in, got, err)
		}
	}
	for _, bad := range []string{"", "x", "1:2:3"} {
		if _, err := ParseDynamic(bad); !errors.Is(err, ErrSpec) {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
	if ListenAddr("", 80) != "localhost:80" || ListenAddr("*", 80) != ":80" || ListenAddr("::1", 80) != "[::1]:80" {
		t.Fatal(ListenAddr("", 80), ListenAddr("*", 80), ListenAddr("::1", 80))
	}
}

func TestWireRoundTrip(t *testing.T) {
	for _, v := range []any{
		&DirectTCP{Host: "h", Port: 80, OrigHost: "10.0.0.1", OrigPort: 4000},
		&ForwardedTCP{BindAddr: "", BindPort: 8080},
		&TCPIPForward{Addr: "localhost", Port: 0},
		&TCPIPForwardReply{Port: 40000},
	} {
		p, err := Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		back := reflect.New(reflect.TypeOf(v).Elem()).Interface()
		if err := Unmarshal(p, back); err != nil || !reflect.DeepEqual(back, v) {
			t.Fatalf("%T: %v %+v", v, err, back)
		}
	}
	if err := Unmarshal(nil, &DirectTCP{}); err == nil {
		t.Fatal("empty params accepted")
	}
	// The spec's vector: direct_tcp{"localhost", 80}.
	p, _ := Marshal(&DirectTCP{Host: "localhost", Port: 80})
	if got := string(p); got != "\xa2\x00\x69localhost\x01\x18\x50" {
		t.Fatalf("vector %x", p)
	}
}

// socksConnect does a SOCKS5 no-auth CONNECT to host:port through proxy
// and returns the connection, which carries the destination's bytes.
func socksConnect(t *testing.T, proxy, host string, port uint32) *net.TCPConn {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write([]byte{socksVersion, 1, socksNoAuth}); err != nil {
		t.Fatal(err)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[1] != socksNoAuth {
		t.Fatalf("method: %v %v", hdr, err)
	}
	req := []byte{socksVersion, socksCmdConnect, 0, socksAddrDomain, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != socksReplySuccess {
		t.Fatalf("connect reply: %v %v", rep, err)
	}
	return c.(*net.TCPConn)
}
