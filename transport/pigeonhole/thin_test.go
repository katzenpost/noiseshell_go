package pigeonhole

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/internal/testutil"
	"github.com/katzenpost/noiseshell_go/thinclient"
	"github.com/katzenpost/noiseshell_go/thinclient/thintest"
	"github.com/katzenpost/noiseshell_go/transport"
)

// fakeDaemon starts an in-process kpclientd and returns a transport over it
// through New, the production constructor.
func fakeDaemon(t *testing.T, d *thintest.Daemon) (*thintest.Daemon, *Transport) {
	t.Helper()
	if d == nil {
		d = &thintest.Daemon{}
	}
	if err := d.Listen(testutil.ShortTempDir(t)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	tr, err := New(transport.Options{Daemon: d.Addr(), StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.(*Transport).Close() })
	tr.(*Transport).poll = 10 * time.Millisecond
	return d, tr.(*Transport)
}

// TestThinBackend moves bytes between a listener and a dialer through two
// thin clients and one fake daemon: the daemon protocol end to end, with
// the box mapping (idempotent writes, boxes not yet written, tombstones).
func TestThinBackend(t *testing.T) {
	d, server := fakeDaemon(t, &thintest.Daemon{Latency: 5 * time.Millisecond})
	client, err := New(transport.Options{Daemon: d.Addr(), StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer client.(*Transport).Close()
	client.(*Transport).poll = 10 * time.Millisecond
	l, err := server.Listen(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cc, sc := connect(t, client.(*Transport), l)
	if caps := cc.Caps(); caps.RecordSizeHint != thintest.DefaultMaxPlaintext-lengthPrefixSize {
		t.Fatalf("caps %+v", caps)
	}
	// Both directions, across a box boundary.
	payload := thintest.DefaultMaxPlaintext - lengthPrefixSize
	data := make([]byte, payload+5)
	for i := range data {
		data[i] = byte(i)
	}
	for _, dir := range []struct{ w, r transport.Conn }{{cc, sc}, {sc, cc}} {
		go dir.w.Write(data)
		got := make([]byte, len(data))
		if _, err := io.ReadFull(dir.r, got); err != nil || string(got) != string(data) {
			t.Fatalf("%v", err)
		}
	}
	// The daemon saw the connect box, its verification read, and the data
	// boxes: 1 + 2*2 writes.
	if d.Writes() != 5 {
		t.Fatalf("%d writes", d.Writes())
	}
	// Resume through the file store rebuilds the connection over the thin
	// client, and a deadline ends a read of an unwritten box.
	id := cc.(*Conn).ID()
	cc.Close()
	rc, err := client.(*Transport).Resume(id)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	rc.SetDeadline(time.Now().Add(100 * time.Millisecond))
	var te interface{ Timeout() bool }
	if _, err := rc.Read(make([]byte, 1)); !errors.As(err, &te) {
		t.Fatalf("deadline: %v", err)
	}
	rc.SetDeadline(time.Time{})
	go rc.Write([]byte("after resume"))
	got := make([]byte, 12)
	if _, err := io.ReadFull(sc, got); err != nil || string(got) != "after resume" {
		t.Fatalf("%q %v", got, err)
	}
}

// TestThinBackendBoxes checks the backend's mapping of the daemon's
// outcomes to the seam's.
func TestThinBackendBoxes(t *testing.T) {
	_, tr := fakeDaemon(t, nil)
	ph := tr.ph
	if ph.MaxPlaintext() != thintest.DefaultMaxPlaintext {
		t.Fatalf("box size %d", ph.MaxPlaintext())
	}
	wc, rc, first, err := ph.NewStream()
	if err != nil {
		t.Fatal(err)
	}
	cx := context.Background()
	if _, _, err := ph.Read(cx, rc, first); !errors.Is(err, ErrBoxNotFound) {
		t.Fatalf("unwritten: %v", err)
	}
	next, err := ph.Write(cx, wc, first, []byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	// Again: idempotent.
	if _, err := ph.Write(cx, wc, first, []byte("one")); err != nil {
		t.Fatal(err)
	}
	b, got, err := ph.Read(cx, rc, first)
	if err != nil || string(b) != "one" {
		t.Fatalf("%q %v", b, err)
	}
	nb, _ := next.MarshalBinary()
	gb, _ := got.MarshalBinary()
	if string(nb) != string(gb) {
		t.Fatal("next index differs between write and read")
	}
	// A tombstone is skipped with its next index.
	if _, err := ph.Write(cx, wc, next, nil); err != nil {
		t.Fatal(err)
	}
	if _, after, err := ph.Read(cx, rc, next); !errors.Is(err, ErrTombstone) || after == nil {
		t.Fatalf("tombstone: %v %v", after, err)
	}
	// readWait polls until the box appears; writeRetry survives a failure.
	wc2, rc2, first2, _ := ph.NewStream()
	go func() {
		time.Sleep(30 * time.Millisecond)
		ph.Write(cx, wc2, first2, []byte("late"))
	}()
	b, _, err = readWait(cx, ph, rc2, first2, 10*time.Millisecond)
	if err != nil || string(b) != "late" {
		t.Fatalf("readWait %q %v", b, err)
	}
	// A closed daemon: the backend reports the closed connection.
	tr.Close()
	if _, err := ph.Write(cx, wc, next, []byte("x")); !errors.Is(err, thinclient.ErrClosed) {
		t.Fatalf("after close: %v", err)
	}
}

func TestNewRejectsBadDaemon(t *testing.T) {
	if _, err := New(transport.Options{Daemon: testutil.ShortTempDir(t) + "/none.sock", StateDir: t.TempDir()}); err == nil {
		t.Fatal("no daemon accepted")
	}
	d := &thintest.Daemon{Geometry: thinclient.PigeonholeGeometry{MaxPlaintextPayloadLength: 1}}
	if err := d.Listen(testutil.ShortTempDir(t)); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := New(transport.Options{Daemon: d.Addr(), StateDir: t.TempDir()}); err == nil {
		t.Fatal("one-byte boxes accepted")
	}
}
