//go:build pigeonhole

package pigeonhole

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/katzenpost/pigeonservice/common"
	"github.com/katzenpost/katzenpost/pigeonservice/common/phtest"
	"github.com/katzenpost/katzenpost/pigeonservice/discovery"
	"github.com/katzenpost/katzenpost/pigeonservice/voucher_router"
	"github.com/katzenpost/pigeonhole_protocols/go/protocols/stream"

	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/transport"
)

const testPoll = 10 * time.Millisecond

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return c
}

func pluginKey(t *testing.T) *common.PluginKey {
	t.Helper()
	pub, priv, err := common.DefaultNIKE.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return &common.PluginKey{Scheme: common.DefaultNIKE, Public: pub, Private: priv}
}

// newNet is katzenpost's in-memory mixnet with that many voucher routers
// and, if directory, a service directory, every request and box delayed
// by about latency: the framework's own test world.
func newNet(t *testing.T, routers int, directory bool, latency time.Duration) *phtest.Network {
	t.Helper()
	n := phtest.NewNetwork()
	n.Latency = latency
	for i := range routers {
		key := pluginKey(t)
		r, err := voucher_router.New(voucher_router.Config{
			Key: key, DBPath: filepath.Join(t.TempDir(), "router.db"),
			PollInterval: testPoll, Retention: time.Hour, Log: newLogger(),
		}, n)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close() })
		n.AddService(voucher_router.RouterCapability, [32]byte{0xa0 + byte(i)}, voucher_router.RouterCapability, common.PluginParams(key),
			func(_ context.Context, p []byte) []byte { return r.Handle(p) })
	}
	if directory {
		key := pluginKey(t)
		d, err := discovery.New(discovery.Config{
			Key: key, DBPath: filepath.Join(t.TempDir(), "directory.db"),
			RefreshInterval: time.Hour, Log: newLogger(),
		}, n)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		n.AddService(discovery.DirectoryCapability, [32]byte{0xdd}, discovery.DirectoryCapability, common.PluginParams(key),
			func(_ context.Context, p []byte) []byte { return d.Handle(p) })
	}
	return n
}

// world is one in-memory mixnet with a listening service.
type world struct {
	net      *phtest.Network
	stateDir string
	server   *Transport
	lis      *Listener
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{net: newNet(t, 2, true, 0), stateDir: t.TempDir()}
	w.server = NewWith(w.net, w.stateDir, testPoll)
	w.listen(t)
	return w
}

// listen starts the service and waits until the directory lists it with
// every router.
func (w *world) listen(t *testing.T) {
	t.Helper()
	l, err := w.server.Listen(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	w.lis = l.(*Listener)
	waitAdvertised(t, w.net, w.lis.ID(), 2)
}

func waitAdvertised(t *testing.T, n *phtest.Network, id common.ServiceID, routers int) {
	t.Helper()
	dir, err := discovery.NewAll(n, nil, testPoll)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if d, err := dir.Lookup(ctx(t), id); err == nil && len(d.Routers) == routers {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("service %x not advertised with %d routers", id[:8], routers)
}

// connect dials the service and accepts the connection.
func (w *world) connect(t *testing.T) (cc, sc transport.Conn) {
	t.Helper()
	client := NewWith(w.net, "", testPoll)
	type res struct {
		c   transport.Conn
		err error
	}
	got := make(chan res, 1)
	go func() {
		c, err := w.lis.Accept(ctx(t))
		got <- res{c, err}
	}()
	cc, err := client.Dial(ctx(t), w.lis.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	r := <-got
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { r.c.Close() })
	return cc, r.c
}

func readN(t *testing.T, r io.Reader, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestServiceID(t *testing.T) {
	var id common.ServiceID
	id[0], id[31] = 0xab, 0x01
	s := FormatServiceID(id)
	if !strings.HasPrefix(s, AddrScheme) || len(s) != len(AddrScheme)+2*ServiceIDSize {
		t.Fatalf("format %q", s)
	}
	for _, in := range []string{s, strings.TrimPrefix(s, AddrScheme), strings.ToUpper(strings.TrimPrefix(s, AddrScheme))} {
		got, err := ParseServiceID(in)
		if err != nil || got != id {
			t.Fatalf("parse %q: %x %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "pigeonhole:", "pigeonhole:hidden", s[:len(s)-2], s + "00", "pigeonhole:" + strings.Repeat("zz", ServiceIDSize)} {
		if _, err := ParseServiceID(bad); !errors.Is(err, ErrServiceID) {
			t.Fatalf("parse %q: %v", bad, err)
		}
	}
}

func TestLabel(t *testing.T) {
	for in, want := range map[string]string{"": DefaultListenerName, "main": "main", "pigeonhole:main": "main", "a.b_c-1": "a.b_c-1"} {
		if got, err := Label(in); err != nil || got != want {
			t.Fatalf("label %q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{".hidden", "-x", "a/b", "..", strings.Repeat("a", MaxLabelLength+1), "sp ace"} {
		if _, err := Label(bad); !errors.Is(err, ErrLabel) {
			t.Fatalf("label %q: %v", bad, err)
		}
	}
}

// TestDialAcceptBytes: noisesh reaches noiseshd by its service id, through
// the directory and a router, and bytes flow both ways, a write larger
// than a box spanning several.
func TestDialAcceptBytes(t *testing.T) {
	w := newWorld(t)
	if !strings.HasPrefix(w.lis.Addr(), AddrScheme) {
		t.Fatalf("addr %q", w.lis.Addr())
	}
	if id, err := ServiceID(w.stateDir, ""); err != nil || FormatServiceID(id) != w.lis.Addr() {
		t.Fatalf("ServiceID %x %v, listener %s", id, err, w.lis.Addr())
	}
	cc, sc := w.connect(t)
	if cc.RemoteAddr() != w.lis.Addr() || !strings.HasPrefix(sc.RemoteAddr(), remotePrefix) {
		t.Fatalf("remote %q %q", cc.RemoteAddr(), sc.RemoteAddr())
	}
	caps := cc.Caps()
	if caps.RTTHint != RTTHint || caps.RecordSizeHint != phtest.DefaultMaxPlaintext-flagsSize || sc.Caps() != caps {
		t.Fatalf("caps %+v %+v", caps, sc.Caps())
	}
	if cc.Binding() != nil {
		t.Fatal("binding")
	}
	msg := make([]byte, 3*phtest.DefaultMaxPlaintext+17)
	rand.Read(msg)
	errc := make(chan error, 1)
	go func() { _, err := cc.Write(msg); errc <- err }()
	if got := readN(t, sc, len(msg)); got != string(msg) {
		t.Fatal("client to server bytes differ")
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	go func() { _, err := sc.Write([]byte("reply")); errc <- err }()
	if got := readN(t, cc, 5); got != "reply" {
		t.Fatalf("reply %q", got)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

// TestCloseSendsEnd: closing one end sends the end box, which the other
// reads as EOF after the data before it; the server's Close ends its
// framework session.
func TestCloseSendsEnd(t *testing.T) {
	w := newWorld(t)
	cc, sc := w.connect(t)
	if _, err := cc.Write([]byte("last words")); err != nil {
		t.Fatal(err)
	}
	cc.Close()
	got, err := io.ReadAll(sc)
	if err != nil || string(got) != "last words" {
		t.Fatalf("read %q %v", got, err)
	}
	if _, err := cc.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write after close: %v", err)
	}
	if _, err := cc.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("read after close: %v", err)
	}
	sc.Close()
	select {
	case <-sc.(*Conn).done:
	case <-time.After(10 * time.Second):
		t.Fatal("server conn not released")
	}
}

// TestSessionsAreIndependent: two clients at once, each its own session.
func TestSessionsAreIndependent(t *testing.T) {
	w := newWorld(t)
	c1, s1 := w.connect(t)
	c2, s2 := w.connect(t)
	go c1.Write([]byte("one"))
	go c2.Write([]byte("two"))
	if readN(t, s1, 3)+readN(t, s2, 3) != "onetwo" {
		t.Fatal("sessions mixed")
	}
}

// TestUnknownService: a service id no directory lists fails the dial.
func TestUnknownService(t *testing.T) {
	w := newWorld(t)
	var other common.ServiceID
	other[0] = 1
	client := NewWith(w.net, "", testPoll)
	if _, err := client.Dial(ctx(t), FormatServiceID(other)); err == nil || !strings.Contains(err.Error(), "looking up service") {
		t.Fatalf("dial unknown: %v", err)
	}
	if _, err := client.Dial(ctx(t), "pigeonhole:hidden"); !errors.Is(err, ErrServiceID) {
		t.Fatalf("dial label: %v", err)
	}
}

// TestNoDirectory: without a service directory a client cannot look the
// service up, and the service still starts, unadvertised.
func TestNoDirectory(t *testing.T) {
	n := newNet(t, 1, false, 0)
	server := NewWith(n, t.TempDir(), testPoll)
	l, err := server.Listen(ctx(t), "x")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client := NewWith(n, "", testPoll)
	if _, err := client.Dial(ctx(t), l.Addr()); !errors.Is(err, ErrNoDirectory) {
		t.Fatalf("dial: %v", err)
	}
}

// TestRestartKeepsID: the service key persists in the listener's
// directory, so a restarted service has the same id and clients reach it
// again; another label is another service.
func TestRestartKeepsID(t *testing.T) {
	w := newWorld(t)
	addr := w.lis.Addr()
	if err := w.lis.Close(); err != nil {
		t.Fatal(err)
	}
	w.listen(t)
	if w.lis.Addr() != addr {
		t.Fatalf("id changed: %s then %s", addr, w.lis.Addr())
	}
	cc, sc := w.connect(t)
	go cc.Write([]byte("again"))
	if got := readN(t, sc, 5); got != "again" {
		t.Fatalf("%q", got)
	}
	other, err := ServiceID(w.stateDir, "other")
	if err != nil || FormatServiceID(other) == addr {
		t.Fatalf("other label: %x %v", other, err)
	}
}

// TestListenerCloseEndsConns: closing the listener ends its connections
// and Accept.
func TestListenerCloseEndsConns(t *testing.T) {
	w := newWorld(t)
	_, sc := w.connect(t)
	errc := make(chan error, 1)
	go func() { _, err := sc.Read(make([]byte, 1)); errc <- err }()
	if err := w.lis.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("read: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("read not ended")
	}
	if _, err := w.lis.Accept(ctx(t)); !errors.Is(err, errListenerClosed) {
		t.Fatalf("accept: %v", err)
	}
	if err := w.lis.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestDeadline(t *testing.T) {
	w := newWorld(t)
	cc, _ := w.connect(t)
	cc.SetDeadline(time.Now().Add(50 * time.Millisecond))
	_, err := cc.Read(make([]byte, 1))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("read past deadline: %v", err)
	}
	cc.SetDeadline(time.Time{})
}

// TestNoiseRecordSpansBoxes writes a u32be-framed Noise record many boxes
// long and reads it back whole.
func TestNoiseRecordSpansBoxes(t *testing.T) {
	w := newWorld(t)
	cc, sc := w.connect(t)
	msg := make([]byte, 100<<10)
	rand.Read(msg)
	errc := make(chan error, 1)
	go func() { errc <- noise.WriteRecord(cc, msg) }()
	got, err := noise.ReadRecord(sc)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("record: %d bytes, %v", len(got), err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

// pipeConn is a msgConn whose peer is the test.
type pipeConn struct{ in, out chan []byte }

func (p *pipeConn) Send(ctx context.Context, msg []byte) error {
	select {
	case p.out <- msg:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *pipeConn) Recv(ctx context.Context) ([]byte, error) {
	select {
	case m := <-p.in:
		return m, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// TestBoxForm: the boxes on the wire are protocols/stream's, a flags byte
// then data; an empty box is skipped, the end box (with or without data)
// is EOF, and a box with another flag bit is refused.
func TestBoxForm(t *testing.T) {
	p := &pipeConn{in: make(chan []byte, 8), out: make(chan []byte, 8)}
	c := newConn(p, 8, RTTHint, "x", context.Background(), nil)
	if _, err := c.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	if a, b := <-p.out, <-p.out; string(a) != "\x000123456" || string(b) != "\x00789" {
		t.Fatalf("boxes %q %q", a, b)
	}
	p.in <- stream.Encode([]byte("ab"), false)
	p.in <- stream.Encode(nil, false)
	p.in <- stream.Encode([]byte("c"), true)
	if got, err := io.ReadAll(c); err != nil || string(got) != "abc" {
		t.Fatalf("read %q %v", got, err)
	}
	c.Close()
	<-c.done
	if end := <-p.out; !bytes.Equal(end, stream.Encode(nil, true)) {
		t.Fatalf("end box %q", end)
	}
	bad := newConn(p, 8, RTTHint, "x", context.Background(), nil)
	p.in <- []byte{0x02, 'x'}
	if _, err := bad.Read(make([]byte, 4)); !errors.Is(err, ErrNotStreamBox) {
		t.Fatalf("bad flags: %v", err)
	}
}

func TestNewNeedsOptions(t *testing.T) {
	if _, err := New(transport.Options{}); !errors.Is(err, ErrNoDaemon) {
		t.Fatalf("no daemon: %v", err)
	}
	tr := NewWith(phtest.NewNetwork(), "", testPoll)
	if _, err := tr.Listen(ctx(t), ""); !errors.Is(err, ErrNoStateDir) {
		t.Fatalf("listen without state_dir: %v", err)
	}
	if _, err := ServiceID("", ""); !errors.Is(err, ErrNoStateDir) {
		t.Fatalf("id without state_dir: %v", err)
	}
	if f, err := tr.Bind(ctx(t), ""); f != nil || err != nil {
		t.Fatal("bind")
	}
	if _, err := tr.ListenFile(nil); !errors.Is(err, ErrNoFD) {
		t.Fatal("listenfile")
	}
}
