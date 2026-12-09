package nativemux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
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
	return pairWith(t, nil)
}

// pairWith is pair with the first mux's conn wrapped by wrap, if set.
func pairWith(t *testing.T, wrap func(transport.Conn) transport.Conn) (*Mux, *Mux) {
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
	if wrap != nil {
		ca = wrap(ca)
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
	start := time.Now()
	if err := ma.Ping(muxtest.Ctx(t)); err != nil {
		t.Fatal(err)
	}
	// Control frames leave at once (phase 5a); on a loopback that is well
	// under the send clock's floor.
	if d := time.Since(start); d > mux.FlushCeilingBase {
		t.Fatalf("ping round trip %v", d)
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

// failingStream fails the mux with ErrRefused (as a refused record on the
// control stream does) at the moment of a write, then fails the write as
// the transport the mux just closed would.
type failingStream struct {
	transport.Stream
	m *Mux
}

func (s failingStream) Write([]byte) (int, error) {
	s.m.fail(mux.ErrRefused)
	return 0, errors.New("Application error 0x0 (local): closed")
}

// failingOpener opens streams whose writes fail the mux set in m.
type failingOpener struct {
	transport.Conn
	m atomic.Pointer[Mux]
}

func (o *failingOpener) OpenStream(ctx context.Context) (transport.Stream, error) {
	s, err := o.Conn.(transport.Multiplexed).OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	return failingStream{s, o.m.Load()}, nil
}

func (o *failingOpener) AcceptStream(ctx context.Context) (transport.Stream, error) {
	return o.Conn.(transport.Multiplexed).AcceptStream(ctx)
}

// TestRefusedDuringSend: an Open or Request whose write fails because the
// mux failed meanwhile reports the mux's error (refused), not the
// transport's close.
func TestRefusedDuringSend(t *testing.T) {
	a, b := pair(t)
	ca, _ := muxtest.OpenPair(t, a, b, "session")
	ch := ca.(*channel)
	ch.w.w = failingStream{ch.s, a}
	if _, _, err := ch.Request(muxtest.Ctx(t), "x", nil); !errors.Is(err, mux.ErrRefused) {
		t.Fatalf("request: %v", err)
	}

	fo := &failingOpener{}
	a, _ = pairWith(t, func(c transport.Conn) transport.Conn { fo.Conn = c; return fo })
	fo.m.Store(a)
	if _, err := a.Open(muxtest.Ctx(t), "session", nil); !errors.Is(err, mux.ErrRefused) {
		t.Fatalf("open: %v", err)
	}
}
