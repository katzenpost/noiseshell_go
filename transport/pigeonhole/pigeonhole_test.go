package pigeonhole

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/katzenpost/pigeonservice/common/phtest"

	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/transport"
)

// pair is a listener and a dialer on one in-memory mixnet with their own
// stores, polling fast.
func pair(t *testing.T) (net *phtest.Network, server, client *Transport, lis transport.Listener) {
	t.Helper()
	net = phtest.NewNetwork()
	server = NewWith(net, &MemStore{}, 10*time.Millisecond)
	client = NewWith(net, &MemStore{}, 10*time.Millisecond)
	l, err := server.Listen(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return net, server, client, l
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return c
}

// connect dials the listener and accepts, returning both ends.
func connect(t *testing.T, client *Transport, l transport.Listener) (cc, sc transport.Conn) {
	t.Helper()
	cx := ctx(t)
	accepted := make(chan transport.Conn, 1)
	errs := make(chan error, 1)
	go func() {
		c, err := l.Accept(cx)
		if err != nil {
			errs <- err
			return
		}
		accepted <- c
	}()
	c, err := client.Dial(cx, l.Addr())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-accepted:
		t.Cleanup(func() { c.Close(); s.Close() })
		return c, s
	case err := <-errs:
		t.Fatal(err)
	}
	return nil, nil
}

func TestAddressRoundTrip(t *testing.T) {
	_, _, _, l := pair(t)
	addr := l.Addr()
	if len(addr) < len(AddrScheme)+10 || addr[:len(AddrScheme)] != AddrScheme {
		t.Fatalf("addr %q", addr)
	}
	wc, first, err := decodeAddr(addr)
	if err != nil {
		t.Fatal(err)
	}
	back, err := encodeAddr(wc, first)
	if err != nil || back != addr {
		t.Fatalf("%q != %q (%v)", back, addr, err)
	}
	for _, bad := range []string{"", "tcp:1", AddrScheme, AddrScheme + "!!!", AddrScheme + "AAAA"} {
		if _, _, err := decodeAddr(bad); !errors.Is(err, ErrAddress) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestDialAcceptAndBytes(t *testing.T) {
	net, _, client, l := pair(t)
	cc, sc := connect(t, client, l)
	// Caps: a long RTT and records that fill a box.
	if caps := cc.Caps(); caps.RTTHint != RTTHint || caps.RecordSizeHint != net.MaxPlaintext()-lengthPrefixSize {
		t.Fatalf("caps %+v", caps)
	}
	// Both directions, several boxes, odd sizes around the box boundary.
	payload := net.MaxPlaintext() - lengthPrefixSize
	for _, n := range []int{1, payload - 1, payload, payload + 1, 3*payload + 7} {
		data := make([]byte, n)
		rand.Read(data)
		for _, dir := range []struct{ w, r transport.Conn }{{cc, sc}, {sc, cc}} {
			go func() {
				if _, err := dir.w.Write(data); err != nil {
					t.Error(err)
				}
			}()
			got := make([]byte, n)
			if _, err := io.ReadFull(dir.r, got); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("%d bytes: %v", n, err)
			}
		}
	}
	// Writes count boxes: the network saw ceil(n/payload) per write.
	before := net.Writes
	cc.Write(make([]byte, 2*payload+1))
	io.ReadFull(sc, make([]byte, 2*payload+1))
	if net.Writes-before != 3 {
		t.Fatalf("%d boxes for 2 boxes + 1 byte", net.Writes-before)
	}
	// A second connection on the same listener gets its own streams.
	cc2, sc2 := connect(t, client, l)
	cc2.Write([]byte("second"))
	got := make([]byte, 6)
	if _, err := io.ReadFull(sc2, got); err != nil || string(got) != "second" {
		t.Fatalf("second: %q %v", got, err)
	}
	// Close ends a pending read on both sides.
	done := make(chan error, 1)
	go func() { _, err := sc.Read(make([]byte, 1)); done <- err }()
	time.Sleep(20 * time.Millisecond)
	sc.Close()
	select {
	case err := <-done:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("read after close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read did not return on close")
	}
	if _, err := sc.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write after close: %v", err)
	}
}

func TestDeadline(t *testing.T) {
	_, _, client, l := pair(t)
	cc, _ := connect(t, client, l)
	cc.SetDeadline(time.Now().Add(100 * time.Millisecond))
	_, err := cc.Read(make([]byte, 1))
	var te interface{ Timeout() bool }
	if !errors.As(err, &te) || !te.Timeout() {
		t.Fatalf("deadline: %v", err)
	}
	cc.SetDeadline(time.Time{})
}

func TestResume(t *testing.T) {
	net, server, client, l := pair(t)
	cc, sc := connect(t, client, l)
	id := cc.(*Conn).ID()
	cc.Write([]byte("one"))
	buf := make([]byte, 3)
	io.ReadFull(sc, buf)
	// The peer writes two boxes; the dialer reads one, then "restarts".
	sc.Write([]byte("alpha"))
	sc.Write([]byte("beta"))
	got := make([]byte, 5)
	if _, err := io.ReadFull(cc, got); err != nil || string(got) != "alpha" {
		t.Fatalf("%q %v", got, err)
	}
	cc.Close()
	rc, err := client.Resume(id)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	got = make([]byte, 4)
	if _, err := io.ReadFull(rc, got); err != nil || string(got) != "beta" {
		t.Fatalf("resumed read %q %v", got, err)
	}
	// And it writes at the right index: the peer reads what follows "one".
	rc.Write([]byte("two"))
	if _, err := io.ReadFull(sc, buf); err != nil || string(buf) != "two" {
		t.Fatalf("resumed write %q %v", buf, err)
	}
	// Server-side resume too, through its own store.
	sid := sc.(*Conn).ID()
	sc.Close()
	rs, err := server.Resume(sid)
	if err != nil {
		t.Fatal(err)
	}
	rc.Write([]byte("three"))
	got = make([]byte, 5)
	if _, err := io.ReadFull(rs, got); err != nil || string(got) != "three" {
		t.Fatalf("server resume %q %v", got, err)
	}
	if err := client.Forget(id); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Resume(id); !errors.Is(err, ErrNoState) {
		t.Fatalf("after forget: %v", err)
	}
	_ = net
}

func TestListenerRestartKeepsAddress(t *testing.T) {
	net := phtest.NewNetwork()
	store := &MemStore{}
	server := NewWith(net, store, 10*time.Millisecond)
	client := NewWith(net, &MemStore{}, 10*time.Millisecond)
	l, err := server.Listen(context.Background(), "srv")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr()
	cc, sc := connect(t, client, l)
	cc.Write([]byte("hi"))
	io.ReadFull(sc, make([]byte, 2))
	l.Close()
	// A new listener over the same store has the same address and does not
	// re-accept the connection it already took.
	server2 := NewWith(net, store, 10*time.Millisecond)
	l2, err := server2.Listen(context.Background(), "srv")
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if l2.Addr() != addr {
		t.Fatalf("address changed: %q %q", l2.Addr(), addr)
	}
	cx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if c, err := l2.Accept(cx); err == nil {
		t.Fatalf("old connect box accepted again: %v", c)
	}
	// A new dial reaches it.
	cc2, sc2 := connect(t, client, l2)
	cc2.Write([]byte("again"))
	got := make([]byte, 5)
	if _, err := io.ReadFull(sc2, got); err != nil || string(got) != "again" {
		t.Fatalf("%q %v", got, err)
	}
	// A different name is a different address.
	l3, _ := server2.Listen(context.Background(), "other")
	defer l3.Close()
	if l3.Addr() == addr {
		t.Fatal("two listeners share an address")
	}
}

func TestConcurrentDialersShareRendezvous(t *testing.T) {
	net := phtest.NewNetwork()
	server := NewWith(net, &MemStore{}, 10*time.Millisecond)
	l, err := server.Listen(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cx := ctx(t)
	const n = 5
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each dialer has its own store, so each starts at the first
			// rendezvous index and must advance past the others.
			client := NewWith(net, &MemStore{}, 10*time.Millisecond)
			c, err := client.Dial(cx, l.Addr())
			if err != nil {
				t.Error(err)
				return
			}
			c.Write([]byte("hello"))
		}()
	}
	for i := 0; i < n; i++ {
		c, err := l.Accept(cx)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 5)
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello" {
			t.Fatalf("%q %v", got, err)
		}
	}
	wg.Wait()
}

func TestFileStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := &FileStore{Dir: dir}
	if _, err := s.Load("listener:x"); !errors.Is(err, ErrNoState) {
		t.Fatalf("missing: %v", err)
	}
	if err := s.Save("listener:x", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := s.Save("listener:x", []byte("two")); err != nil {
		t.Fatal(err)
	}
	b, err := s.Load("listener:x")
	if err != nil || string(b) != "two" {
		t.Fatalf("%q %v", b, err)
	}
	st, _ := os.Stat(filepath.Join(dir, "listener_x"+stateSuffix))
	if st.Mode().Perm() != StateFileMode {
		t.Fatalf("mode %v", st.Mode())
	}
	if dst, _ := os.Stat(dir); dst.Mode().Perm() != StateDirMode {
		t.Fatalf("dir mode %v", dst.Mode())
	}
	if err := s.Delete("listener:x"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("listener:x"); err != nil {
		t.Fatal(err)
	}
	// A transport over the file store survives a "restart" of the listener.
	net := phtest.NewNetwork()
	a := NewWith(net, s, 10*time.Millisecond)
	l, _ := a.Listen(context.Background(), "")
	addr := l.Addr()
	l.Close()
	b2 := NewWith(net, &FileStore{Dir: dir}, 10*time.Millisecond)
	l2, _ := b2.Listen(context.Background(), "")
	if l2.Addr() != addr {
		t.Fatal("file store did not keep the listener")
	}
	l2.Close()
}

func TestNewNeedsOptions(t *testing.T) {
	if _, err := New(transport.Options{}); !errors.Is(err, ErrNoDaemon) {
		t.Fatalf("no daemon: %v", err)
	}
	if _, err := New(transport.Options{Daemon: "/nonexistent"}); !errors.Is(err, ErrNoStateDir) {
		t.Fatalf("no state dir: %v", err)
	}
	if _, err := NewWith(phtest.NewNetwork(), &MemStore{}, 0).ListenFile(nil); !errors.Is(err, ErrNoFD) {
		t.Fatal("ListenFile accepted")
	}
}

// TestNoiseRecordSpansBoxes writes a u32be-framed Noise record larger than
// the old 64 KiB limit and many boxes long, and reads it back whole.
func TestNoiseRecordSpansBoxes(t *testing.T) {
	_, _, client, l := pair(t)
	cc, sc := connect(t, client, l)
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
