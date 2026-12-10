//go:build pigeonhole

package pigeonhole

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/internal/testutil"
	"github.com/katzenpost/noiseshell_go/thinclient"
	"github.com/katzenpost/noiseshell_go/thinclient/thintest"
	"github.com/katzenpost/noiseshell_go/transport"
)

// fakeDaemon starts an in-process kpclientd and returns a transport over it
// through New, the production constructor.
func fakeDaemon(t *testing.T, d *thintest.Daemon, voucherFile string) (*thintest.Daemon, *Transport) {
	t.Helper()
	if d == nil {
		d = &thintest.Daemon{}
	}
	if d.Addr() == "" {
		if err := d.Listen(testutil.ShortTempDir(t)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Close)
	}
	tr, err := New(transport.Options{Daemon: d.Addr(), StateDir: t.TempDir(), VoucherFile: voucherFile})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.(*Transport).Close() })
	tr.(*Transport).poll = testPoll
	return d, tr.(*Transport)
}

// TestThinBackend runs a voucher's whole life through two thin clients and
// one fake daemon: the wire protocol end to end, the four voucher requests
// (served from hpqc/voucher, as kpclientd serves them) and the box mapping
// (idempotent writes, boxes not yet written, tombstones).
func TestThinBackend(t *testing.T) {
	d, server := fakeDaemon(t, &thintest.Daemon{Latency: 5 * time.Millisecond}, "")
	l, err := server.Listen(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	v, err := server.MintVoucher(ctx(t), "", "alice")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "voucher")
	os.WriteFile(file, []byte(FormatVoucherCode(v)), StateFileMode)
	_, client := fakeDaemon(t, d, file)
	w := &world{lis: l}
	cc, sc := w.connect(t, client, "srv")
	if caps := cc.Caps(); caps.RecordSizeHint != thintest.DefaultMaxPlaintext-boxHeaderSize {
		t.Fatalf("caps %+v", caps)
	}
	data := make([]byte, thintest.DefaultMaxPlaintext+5)
	for i := range data {
		data[i] = byte(i)
	}
	for _, dir := range []struct{ w, r transport.Conn }{{cc, sc}, {sc, cc}} {
		go dir.w.Write(data)
		if got := readN(t, dir.r, len(data)); got != string(data) {
			t.Fatal("bytes differ")
		}
	}
	// A second redemption of the code over the daemon is refused.
	_, again := fakeDaemon(t, d, file)
	if _, err := again.Dial(ctx(t), "srv"); !errors.Is(err, ErrVoucherSpent) {
		t.Fatalf("second redemption: %v", err)
	}
	// The voucher requests were the daemon's to answer.
	seen := map[string]bool{}
	for _, r := range d.Requests() {
		switch {
		case r.VoucherMint != nil:
			seen["mint"] = true
		case r.VoucherDeriveStream != nil:
			seen["derive"] = true
		case r.VoucherInduct != nil:
			seen["induct"] = true
		case r.VoucherOpen != nil:
			seen["open"] = true
		}
	}
	if len(seen) != 4 {
		t.Fatalf("voucher requests %v", seen)
	}
	// A deadline ends a read of an unwritten box.
	cc.SetDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := cc.Read(make([]byte, 1)); err == nil {
		t.Fatal("read past deadline")
	}
}

// TestThinBackendBoxes checks the backend's mapping of the daemon's
// outcomes to the seam's.
func TestThinBackendBoxes(t *testing.T) {
	_, tr := fakeDaemon(t, nil, "")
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
	if err := ph.Tombstone(cx, wc, next); err != nil {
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
	d := &thintest.Daemon{Geometry: thinclient.PigeonholeGeometry{MaxPlaintextPayloadLength: boxHeaderSize}}
	if err := d.Listen(testutil.ShortTempDir(t)); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := New(transport.Options{Daemon: d.Addr(), StateDir: t.TempDir()}); err == nil {
		t.Fatal("boxes without room for the header accepted")
	}
}
