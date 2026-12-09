package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/all"
	"golang.org/x/sys/unix"
)

var xxInst = protocol.Instance{Kind: protocol.KindNoise, NIKE: "x25519", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}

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

func socketpair(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	unix.CloseOnExec(fds[0])
	unix.CloseOnExec(fds[1])
	return os.NewFile(uintptr(fds[0]), "a"), os.NewFile(uintptr(fds[1]), "b")
}

// setup runs a real handshake over the named transport, then relays the
// server side through a socketpair, and returns the client mux and the
// reconstructed server mux.
func setup(t *testing.T, transportName, listen string, framed bool) (clientMux, serverMux mux.Mux) {
	t.Helper()
	reg := all.Registry()
	ctor, _ := reg.Lookup(transportName)
	tr, err := ctor(transport.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	l, err := tr.Listen(ctx, listen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	host := static(t)
	type acc struct {
		p   *conn.Pending
		err error
	}
	accepted := make(chan acc, 1)
	go func() {
		c, err := l.Accept(ctx)
		if err != nil {
			accepted <- acc{nil, err}
			return
		}
		p, err := conn.AcceptHandshake(ctx, c, conn.AcceptOptions{Protocol: xxInst, Static: host, Authorizer: allowAll{}})
		accepted <- acc{p, err}
	}()
	addr := l.Addr()
	if transportName == transport.NameTCP {
		addr = addr[len("tcp:"):]
	}
	id := static(t)
	cl, err := conn.Dial(ctx, conn.DialOptions{
		Registry: reg,
		Host:     config.Host{Address: addr, Transport: transportName},
		Protocol: xxInst,
		Identity: id,
		User:     "alice",
		Policy:   conn.PolicyNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cl.Close() })
	a := <-accepted
	if a.err != nil {
		t.Fatal(a.err)
	}
	// Relay the server side.
	trans, sess := socketpair(t)
	m, err := a.p.Session.Export()
	if err != nil {
		t.Fatal(err)
	}
	go Bridge(ctx, a.p.Conn, trans, framed)
	srvSess, err := noise.Import(m)
	if err != nil {
		t.Fatal(err)
	}
	vconn := Conn(sess, a.p.Caps, framed)
	srv, err := conn.NewServer(vconn, srvSess, a.p.User, a.p.ClientKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return cl.Mux, srv.Mux
}

type allowAll struct{}

func (allowAll) Authorize(string, string, []byte) error { return nil }

func TestRelayEcho(t *testing.T) {
	cases := []struct {
		name, transport, listen string
		framed                  bool
	}{
		{"quic", transport.NameQUIC, "127.0.0.1:0", true},
		{"tcp", transport.NameTCP, "tcp:127.0.0.1:0", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cm, sm := setup(t, tc.transport, tc.listen, tc.framed)
			// Server echoes every channel it accepts.
			go func() {
				for {
					in, err := sm.Accept(context.Background())
					if err != nil {
						return
					}
					ch, err := in.Accept()
					if err != nil {
						return
					}
					go func() { io.Copy(ch, ch); ch.Close() }()
				}
			}()
			ch, err := cm.Open(context.Background(), "session", nil)
			if err != nil {
				t.Fatal(err)
			}
			msg := []byte("hello over the relay")
			ch.Write(msg)
			ch.CloseWrite()
			got, err := io.ReadAll(ch)
			if err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("%q %v", got, err)
			}
			ch.Close()
		})
	}
}

func TestRelayBulkAndConcurrent(t *testing.T) {
	cases := []struct {
		name, transport, listen string
		framed                  bool
	}{
		{"quic", transport.NameQUIC, "127.0.0.1:0", true},
		{"tcp", transport.NameTCP, "tcp:127.0.0.1:0", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cm, sm := setup(t, tc.transport, tc.listen, tc.framed)
			go func() {
				for {
					in, err := sm.Accept(context.Background())
					if err != nil {
						return
					}
					ch, err := in.Accept()
					if err != nil {
						return
					}
					go func() { io.Copy(ch, ch); ch.Close() }()
				}
			}()
			n := 4
			if !tc.framed {
				n = 1 // one stream on a bare transport
			}
			data := make([]byte, 1<<20)
			rand.Read(data)
			var wg sync.WaitGroup
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ch, err := cm.Open(context.Background(), "session", nil)
					if err != nil {
						t.Error(err)
						return
					}
					go func() { ch.Write(data); ch.CloseWrite() }()
					got, err := io.ReadAll(ch)
					if err != nil || !bytes.Equal(got, data) {
						t.Errorf("%d bytes back, %v", len(got), err)
					}
					ch.Close()
				}()
			}
			wg.Wait()
		})
	}
}

func TestPlainConnAndFrameLimit(t *testing.T) {
	a, b := socketpair(t)
	defer a.Close()
	defer b.Close()
	c := Conn(a, transport.Caps{}, false)
	if _, ok := c.(transport.Multiplexed); ok {
		t.Fatal("plain conn must not be multiplexed")
	}
	fc := Conn(b, transport.Caps{}, true)
	if _, ok := fc.(transport.Multiplexed); !ok {
		t.Fatal("framed conn must be multiplexed")
	}
	// With nobody on the other end to open the real stream, a session-side
	// open waits for its context.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := fc.(*framedConn).OpenStream(ctx); err != context.DeadlineExceeded {
		t.Fatalf("OpenStream: %v", err)
	}
}

// TestServerOpensChannel: the session side opens a channel (as a
// forwarded_tcp open does), which the relay turns into a real stream the
// transport opens, and bytes flow both ways with half-close.
func TestServerOpensChannel(t *testing.T) {
	cm, sm := setup(t, transport.NameQUIC, "127.0.0.1:0", true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	accepted := make(chan mux.Channel, 1)
	go func() {
		in, err := cm.Accept(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		if in.Type() != "forwarded_tcp" {
			t.Errorf("type %s", in.Type())
		}
		ch, err := in.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		accepted <- ch
	}()
	sch, err := sm.Open(ctx, "forwarded_tcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	cch := <-accepted
	data := make([]byte, 3<<20)
	rand.Read(data)
	go func() { sch.Write(data); sch.CloseWrite() }()
	got, err := io.ReadAll(cch)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("server to client: %d bytes %v", len(got), err)
	}
	go func() { cch.Write(data[:1<<20]); cch.CloseWrite() }()
	got, err = io.ReadAll(sch)
	if err != nil || !bytes.Equal(got, data[:1<<20]) {
		t.Fatalf("client to server: %d bytes %v", len(got), err)
	}
	// Several at once, mixed with client-opened ones.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			in, err := cm.Accept(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			ch, _ := in.Accept()
			io.Copy(ch, ch)
			ch.Close()
		}()
		go func() {
			defer wg.Done()
			ch, err := sm.Open(ctx, "forwarded_tcp", nil)
			if err != nil {
				t.Error(err)
				return
			}
			go func() { ch.Write(data[:100000]); ch.CloseWrite() }()
			got, err := io.ReadAll(ch)
			if err != nil || !bytes.Equal(got, data[:100000]) {
				t.Errorf("echo %d %v", len(got), err)
			}
			ch.Close()
		}()
	}
	wg.Wait()
}
