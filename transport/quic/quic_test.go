package quic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
	quicgo "github.com/quic-go/quic-go"
)

func pair(t *testing.T) (transport.Conn, transport.Conn) {
	t.Helper()
	tr, err := New(transport.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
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
	t.Cleanup(func() { c.Close(); s.Close() })
	return c, s
}

func TestLoopbackControlStreamAndBinding(t *testing.T) {
	c, s := pair(t)
	if len(c.Binding()) != ExporterLength || !bytes.Equal(c.Binding(), s.Binding()) {
		t.Fatalf("binding %x vs %x", c.Binding(), s.Binding())
	}
	if c.Caps().RTTHint != RTTHint {
		t.Fatalf("caps %+v", c.Caps())
	}
	// Conn.Write/Read are the control stream: the client opens, the server
	// accepts, both see id 0.
	if _, err := c.Write([]byte("m1")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(s, buf); err != nil || string(buf) != "m1" {
		t.Fatalf("%q %v", buf, err)
	}
	if _, err := s.Write([]byte("m2")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "m2" {
		t.Fatalf("%q %v", buf, err)
	}
	if id := s.(*Conn).ctrl.ID(); id != ControlStreamID {
		t.Fatalf("server control stream id %d", id)
	}
}

func TestBindingsDifferPerConnection(t *testing.T) {
	a, _ := pair(t)
	b, _ := pair(t)
	if bytes.Equal(a.Binding(), b.Binding()) {
		t.Fatal("two connections share a binding")
	}
}

func TestNativeStreamsHalfCloseAndIDs(t *testing.T) {
	c, s := pair(t)
	// The control stream must exist before channel streams are accepted.
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	one := make([]byte, 1)
	if _, err := io.ReadFull(s, one); err != nil {
		t.Fatal(err)
	}
	mc, ms := c.(transport.Multiplexed), s.(transport.Multiplexed)
	ctx := context.Background()
	cs, err := mc.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := cs.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	ss, err := ms.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cs.ID() != ss.ID() || cs.ID() == ControlStreamID {
		t.Fatalf("ids %d %d", cs.ID(), ss.ID())
	}
	got, err := io.ReadAll(ss)
	if err != nil || string(got) != "data" {
		t.Fatalf("%q %v", got, err)
	}
	// Half-close: the other direction still works.
	if _, err := ss.Write([]byte("back")); err != nil {
		t.Fatal(err)
	}
	ss.CloseWrite()
	got, err = io.ReadAll(cs)
	if err != nil || string(got) != "back" {
		t.Fatalf("%q %v", got, err)
	}
	// Server-opened streams have odd ids, distinct from the client's.
	so, err := ms.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	so.Write([]byte("s"))
	co, err := mc.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if co.ID() != so.ID() || co.ID()%2 == 0 {
		t.Fatalf("server stream id %d", co.ID())
	}
}

func TestCloseUnblocksPeer(t *testing.T) {
	c, s := pair(t)
	c.Write([]byte("x"))
	one := make([]byte, 1)
	io.ReadFull(s, one)
	c.Close()
	if _, err := io.ReadFull(s, one); err == nil {
		t.Fatal("read after peer close succeeded")
	}
}

func TestDeadlineBeforeControlStream(t *testing.T) {
	_, s := pair(t)
	if err := s.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	one := make([]byte, 1)
	start := time.Now()
	if _, err := s.Read(one); err == nil {
		t.Fatal("read succeeded with nothing sent")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("deadline ignored")
	}
}

type fakeExporter struct {
	out []byte
	err error
}

func (f fakeExporter) ExportKeyingMaterial(string, []byte, int) ([]byte, error) { return f.out, f.err }

// TestBindingFailures: an unavailable exporter, one returning the wrong
// length, or an all-zero output is ErrNoBinding with the reason, so the
// handshake never runs without a channel binding.
func TestBindingFailures(t *testing.T) {
	for _, c := range []struct {
		name string
		ex   fakeExporter
		want string
	}{
		{"error", fakeExporter{err: errors.New("exporter unavailable before handshake completion")}, "exporter unavailable"},
		{"short", fakeExporter{out: make([]byte, ExporterLength-1)}, "bytes"},
		{"zero", fakeExporter{out: make([]byte, ExporterLength)}, "all zero"},
	} {
		_, err := exportBinding(c.ex)
		if !errors.Is(err, ErrNoBinding) || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), ExporterLabel) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	good := bytes.Repeat([]byte{7}, ExporterLength)
	if b, err := exportBinding(fakeExporter{out: good}); err != nil || !bytes.Equal(b, good) {
		t.Fatalf("good exporter: %x %v", b, err)
	}
	// A TLS state with no exporter at all (never from a completed
	// handshake) is an error too, not a panic.
	if _, err := exportBinding(&tls.ConnectionState{}); !errors.Is(err, ErrNoBinding) {
		t.Fatalf("zero TLS state: %v", err)
	}
}

// TestConcurrentStreamsBeforeControl opens many streams from both sides at
// once on fresh connections, before either side touched the control
// stream. Stream ids are assigned by QUIC (RFC 9000 section 2.1: the low
// two bits are initiator and direction), not by quic-go convention; the
// test asserts what the mux relies on: the control stream is id 0 on both
// sides, every other stream has the initiator's parity, ids are distinct
// and both ends see the same id for the same stream.
func TestConcurrentStreamsBeforeControl(t *testing.T) {
	const n = 32
	c, s := pair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	type opened struct {
		id  uint64
		err error
	}
	open := func(conn transport.Conn, results chan<- opened) {
		st, err := conn.(transport.Multiplexed).OpenStream(ctx)
		if err != nil {
			results <- opened{err: err}
			return
		}
		id := st.(interface{ ID() uint64 }).ID()
		// The id travels in the data so the peer can compare.
		_, err = st.Write([]byte{byte(id), byte(id >> 8)})
		results <- opened{id: id, err: err}
	}
	accept := func(conn transport.Conn, results chan<- opened) {
		st, err := conn.(transport.Multiplexed).AcceptStream(ctx)
		if err != nil {
			results <- opened{err: err}
			return
		}
		var b [2]byte
		if _, err := io.ReadFull(st, b[:]); err != nil {
			results <- opened{err: err}
			return
		}
		id := st.(interface{ ID() uint64 }).ID()
		if uint64(b[0])|uint64(b[1])<<8 != id {
			err = fmt.Errorf("stream %d carries the opener's id %d", id, uint64(b[0])|uint64(b[1])<<8)
		}
		results <- opened{id: id, err: err}
	}
	for _, dir := range []struct {
		opener, acceptor transport.Conn
		parity           uint64
	}{{c, s, 0}, {s, c, 1}} {
		opens, accepts := make(chan opened, n), make(chan opened, n)
		for range n {
			go open(dir.opener, opens)
			go accept(dir.acceptor, accepts)
		}
		seen := map[uint64]bool{}
		for range n {
			o, a := <-opens, <-accepts
			if o.err != nil || a.err != nil {
				t.Fatalf("open %v accept %v", o.err, a.err)
			}
			if o.id == ControlStreamID || o.id%4 != dir.parity || seen[o.id] {
				t.Fatalf("stream id %d (parity %d, control %d)", o.id, dir.parity, ControlStreamID)
			}
			seen[o.id] = true
		}
	}
	for _, conn := range []transport.Conn{c, s} {
		cs, err := conn.(*Conn).control()
		if err != nil || cs.ID() != ControlStreamID {
			t.Fatalf("control stream %v %v", cs, err)
		}
	}
}

// Bind then ListenFile is Listen: a socket opened by one party serves QUIC
// for another.
func TestBindAndListenFile(t *testing.T) {
	tr, _ := New(transport.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	f, err := tr.Bind(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := tr.ListenFile(f)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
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
	defer c.Close()
	s := <-accepted
	if s == nil {
		t.FailNow()
	}
	defer s.Close()
	c.Write([]byte("hi"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(s, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("%q %v", buf, err)
	}
	// A non-UDP descriptor is refused.
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tf, _ := tl.(*net.TCPListener).File()
	tl.Close()
	if _, err := tr.ListenFile(tf); !errors.Is(err, ErrNotUDP) {
		t.Fatalf("tcp socket as quic: %v", err)
	}
}

// Migrating between loopback sockets in the middle of a transfer: every
// byte arrives, in order, and both sides see the new address.
func TestMigrateMidTransfer(t *testing.T) {
	c, s := pair(t)
	cq, sq := c.(*Conn), s.(*Conn)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cs, err := cq.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const total, chunk = 8 << 20, 64 << 10
	src := make([]byte, total)
	rand.Read(src)
	got := make(chan []byte, 1)
	go func() {
		ss, err := sq.AcceptStream(ctx)
		if err != nil {
			t.Error(err)
			got <- nil
			return
		}
		b, _ := io.ReadAll(ss)
		got <- b
	}()
	before := cq.LocalAddr()
	for off := 0; off < total; off += chunk {
		if _, err := cs.Write(src[off : off+chunk]); err != nil {
			t.Fatal(err)
		}
		if off == total/4 || off == total/2 {
			if err := cq.Migrate(ctx, "127.0.0.1:0"); err != nil {
				t.Fatalf("migrate at %d: %v", off, err)
			}
		}
	}
	cs.CloseWrite()
	b := <-got
	if !bytes.Equal(b, src) {
		t.Fatalf("received %d of %d bytes intact", len(b), total)
	}
	if after := cq.LocalAddr(); after == before {
		t.Fatalf("local address unchanged: %s", after)
	}
	if sq.RemoteAddr() != cq.LocalAddr() {
		t.Fatalf("server sees %s, client is at %s", sq.RemoteAddr(), cq.LocalAddr())
	}
	if err := sq.Migrate(ctx, ""); !errors.Is(err, ErrNotClient) {
		t.Fatalf("server migrate: %v", err)
	}
}

// TestMigrateRacingClose: a Close between the path switch and Migrate
// recording the path must not leak the new socket, and a Migrate after
// Close opens none (concurrency-model review of PR #17).
func TestMigrateRacingClose(t *testing.T) {
	c, _ := pair(t)
	cq := c.(*Conn)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var switched *quicgo.Transport
	cq.afterSwitch = func(qt *quicgo.Transport) {
		switched = qt
		cq.Close()
	}
	if err := cq.Migrate(ctx, "127.0.0.1:0"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("migrate racing close: %v", err)
	}
	cq.pathsMu.Lock()
	n := len(cq.paths)
	cq.pathsMu.Unlock()
	if n != 0 {
		t.Fatalf("%d paths kept after close", n)
	}
	// The socket of the abandoned path is closed.
	if _, err := switched.Conn.WriteTo([]byte{0}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("socket of the abandoned path still open: %v", err)
	}
	cq.afterSwitch = nil
	if err := cq.Migrate(ctx, "127.0.0.1:0"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("migrate after close: %v", err)
	}
}
