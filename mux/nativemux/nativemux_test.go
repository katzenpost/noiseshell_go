package nativemux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/mux/muxtest"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/quic"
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

// quicPair dials a loopback QUIC listener and returns both conns.
func quicPair(t *testing.T) (transport.Conn, transport.Conn) {
	t.Helper()
	tr, err := quic.New(transport.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := muxtest.Ctx(t)
	l, err := tr.Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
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
	s := <-accepted
	if s == nil {
		t.FailNow()
	}
	return c, s
}

// pair runs a real XX handshake over QUIC and returns the two muxes.
func pair(t *testing.T) (*Mux, *Mux) {
	t.Helper()
	ca, cb := quicPair(t)
	ini, err := noise.Initiator(xxInst, static(t), nil, ca.Binding())
	if err != nil {
		t.Fatal(err)
	}
	res, err := noise.Responder(xxInst, static(t), cb.Binding())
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
	if sr == nil {
		t.FailNow()
	}
	ma, err := New(ca, si)
	if err != nil {
		t.Fatal(err)
	}
	mb, err := New(cb, sr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ma.Close(); mb.Close() })
	return ma, mb
}

func TestSuite(t *testing.T) {
	muxtest.Suite(t, func(t *testing.T) (mux.Mux, mux.Mux) {
		a, b := pair(t)
		return a, b
	})
}

func TestChannelIDsAreStreamIDs(t *testing.T) {
	ma, mb := pair(t)
	a, b := muxtest.OpenPair(t, ma, mb, "session")
	if a.ID() != b.ID() {
		t.Fatalf("ids differ: %d %d", a.ID(), b.ID())
	}
	if a.ID() == uint32(mux.ControlStreamID) || a.ID()%4 != 0 {
		t.Fatalf("client-opened channel id %d is not a client bidirectional QUIC stream id", a.ID())
	}
	c, d := muxtest.OpenPair(t, mb, ma, "session")
	if c.ID() != d.ID() || c.ID()%4 != 1 {
		t.Fatalf("server-opened channel id %d", c.ID())
	}
}

func TestPingPongAndFlush(t *testing.T) {
	ma, mb := pair(t)
	if err := ma.Ping(muxtest.Ctx(t)); err != nil {
		t.Fatal(err)
	}
	if err := mb.Flush(); err != nil {
		t.Fatal(err)
	}
	ma.Close()
	if err := ma.Flush(); !errors.Is(err, mux.ErrClosed) {
		t.Fatalf("flush after close: %v", err)
	}
}

func TestNotMultiplexed(t *testing.T) {
	a, _ := net.Pipe()
	if _, err := New(bare{a}, &noise.Session{}); !errors.Is(err, ErrNotMultiplexed) {
		t.Fatalf("got %v", err)
	}
}

type bare struct{ net.Conn }

func (bare) Caps() transport.Caps { return transport.Caps{} }
func (bare) Binding() []byte      { return nil }
func (bare) RemoteAddr() string   { return "" }

// A short rekey interval forces per-stream rekeys during a transfer.
func TestTimeBasedRekeyPerStream(t *testing.T) {
	ma, mb := pair(t)
	ma.setRekeyInterval(10 * time.Millisecond)
	a, b := muxtest.OpenPair(t, ma, mb, "file")
	go func() {
		for i := 0; i < 10; i++ {
			a.Write([]byte("chunk"))
			time.Sleep(15 * time.Millisecond)
		}
		a.CloseWrite()
	}()
	got, err := io.ReadAll(b)
	if err != nil || !bytes.Equal(got, bytes.Repeat([]byte("chunk"), 10)) {
		t.Fatalf("%q %v", got, err)
	}
	// The control stream was idle and must not have rekeyed; the channel
	// stream did (its send nonce restarted).
	ach := a.(*channel)
	ach.w.mu.Lock()
	n := ach.w.cs.Nonce()
	ach.w.mu.Unlock()
	if n > 3 {
		t.Fatalf("channel send nonce %d after 11 records: no rekey", n)
	}
	if err := ma.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// setRekeyInterval shrinks the time budget of streams opened from now on.
func (m *Mux) setRekeyInterval(d time.Duration) {
	m.mu.Lock()
	m.rekeyInterval = d
	m.mu.Unlock()
}

// TestSessionExitOrder: exit_status and exit_signal come after the last
// data and eof and before close, and the stream's FIN after close.
func TestSessionExitOrder(t *testing.T) {
	ma, mb := pair(t)
	var tr muxtest.Trace
	ma.SetTrace(tr.Record)
	muxtest.SessionExitOrder(t, ma, mb, &tr)
}
