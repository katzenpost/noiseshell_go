//go:build pigeonhole

package pigeonhole

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	cpki "github.com/katzenpost/katzenpost/core/pki"
	pgeo "github.com/katzenpost/katzenpost/pigeonhole/geo"
	"github.com/katzenpost/noiseshell_go/internal/testutil"
	"github.com/katzenpost/noiseshell_go/internal/thintest"
	"github.com/katzenpost/noiseshell_go/transport"
)

// fakeDaemon starts an in-process kpclientd that hands its thin clients a
// PKI document (an empty one: no routers, no directories).
func fakeDaemon(t *testing.T, d *thintest.Daemon) *thintest.Daemon {
	t.Helper()
	doc, err := cbor.Marshal(&cpki.Document{Epoch: 1})
	if err != nil {
		t.Fatal(err)
	}
	d.PKIDocument = doc
	if err := d.Listen(testutil.ShortTempDir(t)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d
}

// TestThinBackend connects through New, the production constructor, to an
// in-process fake kpclientd, on first use and once: the box geometry
// reaches MaxPlaintext, and boxes written through it read back.
func TestThinBackend(t *testing.T) {
	d := fakeDaemon(t, &thintest.Daemon{})
	tr, err := New(transport.Options{Daemon: d.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	pt := tr.(*Transport)
	defer pt.Close()
	if pt.ph != nil {
		t.Fatal("connected before first use")
	}
	ph, err := pt.backend()
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := pt.backend(); again != ph {
		t.Fatal("second backend call reconnected")
	}
	if ph.MaxPlaintext() != thintest.DefaultMaxPlaintext {
		t.Fatalf("max plaintext %d", ph.MaxPlaintext())
	}
	wc, rc, idx, err := ph.NewStream()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := ph.Write(ctx, wc, idx, []byte("box")); err != nil {
		t.Fatal(err)
	}
	got, _, err := ph.Read(ctx, rc, idx)
	if err != nil || !bytes.Equal(got, []byte("box")) {
		t.Fatalf("read %q %v", got, err)
	}
	// A mixnet without a directory: the client cannot look a service up.
	if _, err := tr.Dial(ctx, FormatServiceID([32]byte{1})); !errors.Is(err, ErrNoDirectory) {
		t.Fatalf("dial: %v", err)
	}
	if err := pt.Close(); err != nil {
		t.Fatal(err)
	}
	if pt.ph != nil {
		t.Fatal("still connected after Close")
	}
	// And a service over it: unadvertised, its id from its key.
	state := t.TempDir()
	st, err := New(transport.Options{Daemon: d.Addr(), StateDir: state})
	if err != nil {
		t.Fatal(err)
	}
	defer st.(*Transport).Close()
	l, err := st.Listen(ctx, "main")
	if err != nil {
		t.Fatal(err)
	}
	id, err := ServiceID(state, "main")
	if err != nil || l.Addr() != FormatServiceID(id) {
		t.Fatalf("listener %s, key %x %v", l.Addr(), id, err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestThinRejectsBadDaemon(t *testing.T) {
	if _, _, err := dialThin(testutil.ShortTempDir(t) + "/none.sock"); err == nil {
		t.Fatal("no daemon accepted")
	}
	tr, err := New(transport.Options{Daemon: testutil.ShortTempDir(t) + "/none.sock"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Dial(context.Background(), FormatServiceID([32]byte{1})); err == nil {
		t.Fatal("dial without a daemon")
	}
	d := fakeDaemon(t, &thintest.Daemon{Geometry: pgeo.Geometry{MaxPlaintextPayloadLength: flagsSize}})
	if _, _, err := dialThin(d.Addr()); err == nil {
		t.Fatal("boxes without room for data accepted")
	}
}

// TestThinWaitsForPKI: a daemon that holds no PKI document yet is not
// handed to the framework, whose router and directory lookups need one.
func TestThinWaitsForPKI(t *testing.T) {
	old := dialTimeout
	dialTimeout = 300 * time.Millisecond
	t.Cleanup(func() { dialTimeout = old })
	d := &thintest.Daemon{}
	if err := d.Listen(testutil.ShortTempDir(t)); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, _, err := dialThin(d.Addr()); err == nil || !strings.Contains(err.Error(), "no PKI document") {
		t.Fatalf("daemon without a document: %v", err)
	}
}
