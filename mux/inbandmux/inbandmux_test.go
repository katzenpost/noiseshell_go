package inbandmux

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
	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/transport"
)

var xxInst = protocol.Instance{Kind: protocol.KindNoise, NIKE: "x25519", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}

// pipeConn is a transport.Conn over one end of net.Pipe that counts the
// records (Writes) it sends.
type pipeConn struct {
	net.Conn
	caps   transport.Caps
	writes atomic.Int64
}

func (p *pipeConn) Write(b []byte) (int, error) {
	p.writes.Add(1)
	return p.Conn.Write(b)
}
func (p *pipeConn) Caps() transport.Caps { return p.caps }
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

// pair runs a real XX handshake over net.Pipe and returns the two muxes
// and the two conns (for record counting).
func pair(t *testing.T, caps transport.Caps) (*Mux, *Mux, *pipeConn, *pipeConn) {
	t.Helper()
	a, b := net.Pipe()
	ca, cb := &pipeConn{Conn: a, caps: caps}, &pipeConn{Conn: b, caps: caps}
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
	ca.writes.Store(0)
	cb.writes.Store(0)
	ma, mb := New(ca, si), New(cb, sr)
	t.Cleanup(func() { ma.Close(); mb.Close() })
	return ma, mb, ca, cb
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

// openPair opens a channel from a to b and accepts it.
func openPair(t *testing.T, a, b *Mux, typ string) (mux.Channel, mux.Channel) {
	t.Helper()
	type res struct {
		ch  mux.Channel
		err error
	}
	rc := make(chan res, 1)
	go func() {
		in, err := b.Accept(ctx(t))
		if err != nil {
			rc <- res{nil, err}
			return
		}
		if in.Type() != typ {
			rc <- res{nil, errors.New("type " + in.Type())}
			return
		}
		ch, err := in.Accept()
		rc <- res{ch, err}
	}()
	ca, err := a.Open(ctx(t), typ, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := <-rc
	if r.err != nil {
		t.Fatal(r.err)
	}
	return ca, r.ch
}

func TestOpenBothDirectionsAndInterleave(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{RTTHint: time.Millisecond})
	a1, b1 := openPair(t, ma, mb, "session")
	b2, a2 := openPair(t, mb, ma, "file")
	if a1.Type() != "session" || b2.Type() != "file" {
		t.Fatal("types")
	}
	// Interleaved writes on two channels in both directions.
	msgs := map[mux.Channel][]byte{a1: []byte("one"), b1: []byte("uno"), b2: []byte("two"), a2: []byte("dos")}
	readers := map[mux.Channel]mux.Channel{a1: b1, b1: a1, b2: a2, a2: b2}
	for i := 0; i < 20; i++ {
		for w, m := range msgs {
			if _, err := w.Write(m); err != nil {
				t.Fatal(err)
			}
		}
	}
	for w, m := range msgs {
		want := bytes.Repeat(m, 20)
		got := make([]byte, len(want))
		if _, err := io.ReadFull(readers[w], got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("got %q", got)
		}
	}
	// Stderr is separate from data.
	if _, err := b1.Stderr().Write([]byte("warn")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(a1.Stderr(), buf); err != nil || string(buf) != "warn" {
		t.Fatalf("stderr %q %v", buf, err)
	}
}

func TestOpenRejectedAndParams(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	params := frame.Params{0xa1, 0x00, 0x01}
	go func() {
		in, err := mb.Accept(ctx(t))
		if err != nil {
			t.Error(err)
			return
		}
		if !bytes.Equal(in.Params(), params) {
			t.Errorf("params %x", in.Params())
		}
		in.Reject(mux.OpenErrUnknownType, "no such type")
	}()
	_, err := ma.Open(ctx(t), "bogus", params)
	var oe *mux.OpenError
	if !errors.As(err, &oe) || oe.Code != mux.OpenErrUnknownType || oe.Msg != "no such type" {
		t.Fatalf("want OpenError, got %v", err)
	}
}

func TestRequestReply(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	a, b := openPair(t, ma, mb, "session")
	go func() {
		req := <-b.Requests()
		if req.Kind != "exec" || !bytes.Equal(req.Params, frame.Params{0xa0}) {
			t.Errorf("request %+v", req)
		}
		req.Reply(true, frame.Params{0xa1, 0x01, 0x02})
		req = <-b.Requests()
		req.Reply(false, nil)
	}()
	ok, reply, err := a.Request(ctx(t), "exec", frame.Params{0xa0})
	if err != nil || !ok || !bytes.Equal(reply, frame.Params{0xa1, 0x01, 0x02}) {
		t.Fatalf("%v %v %x", ok, err, reply)
	}
	ok, _, err = a.Request(ctx(t), "pty", nil)
	if err != nil || ok {
		t.Fatalf("second request: %v %v", ok, err)
	}
}

func TestHalfClose(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	a, b := openPair(t, ma, mb, "session")
	if _, err := a.Write([]byte("last words")); err != nil {
		t.Fatal(err)
	}
	if err := a.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(b)
	if err != nil || string(got) != "last words" {
		t.Fatalf("%q %v", got, err)
	}
	// eof did not close the other direction.
	if _, err := b.Write([]byte("still here")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 10)
	if _, err := io.ReadFull(a, buf); err != nil || string(buf) != "still here" {
		t.Fatalf("%q %v", buf, err)
	}
	// Writing after our own eof fails.
	if _, err := a.Write([]byte("x")); !errors.Is(err, mux.ErrClosed) {
		t.Fatalf("write after eof: %v", err)
	}
	// eor: a stops reading; b's writes fail once the eor arrives.
	if err := a.CloseRead(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := b.Write([]byte("into the void"))
		if errors.Is(err, mux.ErrPeerStoppedReading) {
			break
		}
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("want ErrPeerStoppedReading, got %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// close: both directions end.
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(a); err != nil {
		t.Fatalf("read after peer close: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		_, _, err := a.Request(ctx(t), "exit_status", nil)
		if errors.Is(err, mux.ErrClosed) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("want ErrClosed, got %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestWindowExhaustionBlocksUntilCredit(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	const window = 64 * 1024
	ma.window, mb.window = window, window
	a, b := openPair(t, ma, mb, "file")
	payload := bytes.Repeat([]byte{7}, window)
	if _, err := a.Write(payload); err != nil {
		t.Fatal(err)
	}
	blocked := make(chan error, 1)
	go func() {
		_, err := a.Write([]byte{8})
		blocked <- err
	}()
	select {
	case err := <-blocked:
		t.Fatalf("write beyond the window returned early: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	got := make([]byte, window+1)
	if _, err := io.ReadFull(b, got); err != nil {
		t.Fatal(err)
	}
	if err := <-blocked; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:window], payload) || got[window] != 8 {
		t.Fatal("data mismatch")
	}
}

func TestBatchingOneRecord(t *testing.T) {
	ma, mb, ca, _ := pair(t, transport.Caps{RTTHint: 400 * time.Millisecond})
	ma.collectionDelay = 100 * time.Millisecond
	a, b := openPair(t, ma, mb, "session")
	before := ca.writes.Load()
	for i := 0; i < 50; i++ {
		if _, err := a.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	got := make([]byte, 50)
	if _, err := io.ReadFull(b, got); err != nil {
		t.Fatal(err)
	}
	if n := ca.writes.Load() - before; n != 1 {
		t.Fatalf("50 small writes produced %d records, want 1", n)
	}
	for i := range got {
		if got[i] != byte(i) {
			t.Fatal("order")
		}
	}
	// Flush sends immediately, without waiting for the clock.
	before = ca.writes.Load()
	a.Write([]byte("now"))
	start := time.Now()
	if err := ma.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(b, got[:3]); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 50*time.Millisecond || ca.writes.Load()-before != 1 {
		t.Fatalf("flush took %v, %d records", time.Since(start), ca.writes.Load()-before)
	}
}

func TestLargeWriteSplitsIntoMaxPayloadFrames(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	a, b := openPair(t, ma, mb, "file")
	big := bytes.Repeat([]byte("abcdefgh"), 100*1024/8) // 100 KiB
	go func() {
		if _, err := a.Write(big); err != nil {
			t.Error(err)
		}
		a.CloseWrite()
	}()
	got, err := io.ReadAll(b)
	if err != nil || !bytes.Equal(got, big) {
		t.Fatalf("len %d err %v", len(got), err)
	}
}

func TestCloseFailsEverything(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	a, _ := openPair(t, ma, mb, "session")
	ma.Close()
	if _, err := a.Write([]byte("x")); !errors.Is(err, mux.ErrClosed) {
		t.Fatalf("write: %v", err)
	}
	if _, err := ma.Open(ctx(t), "session", nil); !errors.Is(err, mux.ErrClosed) {
		t.Fatalf("open: %v", err)
	}
	// The peer sees the connection go away.
	if _, err := mb.Accept(ctx(t)); err == nil {
		t.Fatal("accept on dead mux")
	}
}

func TestPingPong(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	if err := ma.Ping(ctx(t)); err != nil {
		t.Fatal(err)
	}
	_ = mb
}

// A locally closed channel may still receive the peer's frames until the
// peer's close arrives; they must not kill the connection.
func TestFramesAfterLocalClose(t *testing.T) {
	for i := 0; i < 20; i++ {
		ma, mb, _, _ := pair(t, transport.Caps{RTTHint: 50 * time.Millisecond})
		a, b := openPair(t, ma, mb, "session")
		go func() {
			b.Write([]byte("late data"))
			b.Stderr().Write([]byte("late err"))
			b.Request(ctx(t), "exit_status", nil)
			b.CloseWrite()
		}()
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		// The connection is still fine: a new channel works.
		c, d := openPair(t, ma, mb, "session")
		if _, err := c.Write([]byte("alive")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(d, buf); err != nil || string(buf) != "alive" {
			t.Fatalf("%q %v", buf, err)
		}
		ma.Close()
		mb.Close()
	}
}

// An Open abandoned by its context still has an open_ok coming; the mux
// answers it with close and the acceptor's channel ends.
func TestOpenAbandoned(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ma.Open(cctx, "session", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	in, err := mb.Accept(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	ch, err := in.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(ch); err != nil {
		t.Fatalf("abandoned channel must end with EOF, got %v", err)
	}
	c, d := openPair(t, ma, mb, "session")
	c.Write([]byte("ok"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(d, buf); err != nil {
		t.Fatal(err)
	}
}

// TestRemainderAfterFullRecord enqueues frames one kick at a time until a
// record is full: the coalescer sends the full record at once and must
// still send the frame left over on the clock, though no kick is pending.
func TestRemainderAfterFullRecord(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	ma.collectionDelay = 500 * time.Millisecond
	a, b := openPair(t, ma, mb, "session")
	ch := a.(*channel)
	const part = 30000
	payload := bytes.Repeat([]byte{9}, 3*part)
	for i := 0; i < 3; i++ {
		if err := ma.enqueue(&frame.Data{Ch: ch.peerID, Bytes: payload[i*part : (i+1)*part]}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond) // let the coalescer take this kick
	}
	got := make(chan error, 1)
	go func() {
		buf := make([]byte, len(payload))
		_, err := io.ReadFull(b, buf)
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the frame after the full record was never sent")
	}
}
