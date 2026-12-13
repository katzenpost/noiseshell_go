//go:build pigeonhole

package pigeonhole

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/transport"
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

type allowAll struct{}

func (allowAll) Authorize(string, string, []byte) error { return nil }

// TestNoiseOverPigeonhole runs the real handshake, multiplexer and a
// channel echo over the in-memory mixnet with a simulated latency, through
// conn.Dial and conn.Accept and the transport registry, the client
// reaching the service by its id through the directory and a router: the
// handshake timer scales from RTTHint and records are sized to the box.
func TestNoiseOverPigeonhole(t *testing.T) {
	if testing.Short() {
		t.Skip("the send clock on a 30 s RTT makes this a half-minute test")
	}
	net := newNet(t, 1, true, 20*time.Millisecond)
	server := NewWith(net, t.TempDir(), testPoll)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	l, err := server.Listen(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	waitAdvertised(t, net, l.(*Listener).ID(), 1)
	noiseEcho(t, ctx, l, NewWith(net, "", testPoll), 5000)
}

// noiseEcho dials the service l is through client with conn.Dial, accepts
// it with conn.Accept, and echoes n bytes over a session channel.
func noiseEcho(t *testing.T, ctx context.Context, l transport.Listener, client transport.Transport, n int) {
	t.Helper()
	reg := transport.Registry{Name: func(transport.Options) (transport.Transport, error) { return client, nil }}
	host := static(t)
	type res struct {
		s   *conn.Server
		err error
	}
	accepted := make(chan res, 1)
	go func() {
		c, err := l.Accept(ctx)
		if err != nil {
			accepted <- res{nil, err}
			return
		}
		s, err := conn.Accept(ctx, c, conn.AcceptOptions{Protocol: xxInst, Static: host, Authorizer: allowAll{}})
		accepted <- res{s, err}
	}()
	cl, err := conn.Dial(ctx, conn.DialOptions{
		Registry: reg,
		Host:     config.Host{Address: l.Addr(), Transport: Name},
		Protocol: xxInst,
		Identity: static(t),
		User:     "alice",
		Policy:   conn.PolicyNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	r := <-accepted
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.s.Close()
	if cl.Caps.RTTHint != RTTHint || conn.HandshakeTimeout(cl.Caps) < 10*time.Minute {
		t.Fatalf("caps %+v timeout %v", cl.Caps, conn.HandshakeTimeout(cl.Caps))
	}
	// A channel echo in both directions.
	go func() {
		in, err := r.s.Mux.Accept(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		ch, err := in.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		io.Copy(ch, ch)
		ch.Close()
	}()
	ch, err := cl.Mux.Open(ctx, channel.TypeSession, nil)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i)
	}
	go func() { ch.Write(data); ch.CloseWrite() }()
	got, err := io.ReadAll(ch)
	if err != nil || len(got) != len(data) {
		t.Fatalf("echo %d bytes %v", len(got), err)
	}
	for i := range got {
		if got[i] != data[i] {
			t.Fatalf("byte %d differs", i)
		}
	}
	var _ mux.Mux = cl.Mux
}
