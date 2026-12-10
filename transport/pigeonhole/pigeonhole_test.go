//go:build pigeonhole

package pigeonhole

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/hpqc/bacap"

	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/transport"
)

const testPoll = 10 * time.Millisecond

func (n *memNet) writes() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.Writes
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return c
}

// world is one in-memory mixnet with a server transport and its listener.
type world struct {
	net         *memNet
	serverStore *MemStore
	server      *Transport
	lis         transport.Listener
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{net: newMemNet(), serverStore: &MemStore{}}
	w.server = NewWith(w.net, w.serverStore, testPoll)
	w.listen(t)
	return w
}

func (w *world) listen(t *testing.T) {
	t.Helper()
	l, err := w.server.Listen(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	w.lis = l
}

// mint mints a voucher named name and writes its code to a file, as the
// operator hands it to a user.
func (w *world) mint(t *testing.T, name string) (voucher []byte, file string) {
	t.Helper()
	v, err := w.server.MintVoucher(ctx(t), "", name)
	if err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(t.TempDir(), "voucher")
	if err := os.WriteFile(file, []byte(FormatVoucherCode(v)+"\n"), StateFileMode); err != nil {
		t.Fatal(err)
	}
	return v, file
}

// client is a client transport with its own store, redeeming file.
func (w *world) client(file string) (*Transport, *MemStore) {
	s := &MemStore{}
	c := NewWith(w.net, s, testPoll)
	c.SetVoucherFile(file)
	return c, s
}

// connect dials label and accepts, returning both ends.
func (w *world) connect(t *testing.T, client *Transport, label string) (cc, sc transport.Conn) {
	t.Helper()
	cx := ctx(t)
	c, err := client.Dial(cx, AddrScheme+label)
	if err != nil {
		t.Fatal(err)
	}
	// The server learns of the connection from its first box.
	go c.Write([]byte("hi"))
	s, err := w.lis.Accept(cx)
	if err != nil {
		t.Fatal(err)
	}
	if got := readN(t, s, 2); got != "hi" {
		t.Fatalf("first box %q", got)
	}
	t.Cleanup(func() { c.Close(); s.Close() })
	return c, s
}

func readN(t *testing.T, r io.Reader, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatalf("read %d: %v", n, err)
	}
	return string(b)
}

func TestVoucherCode(t *testing.T) {
	// hushphone src/sound.rs: the T-Deck fixtures' voucher, its code and
	// its check digits.
	v, _ := hex.DecodeString("f2ca3f0fe0fdaa414c9e55ebcd95495de017271f1c06a56c8a1bbf856cae6d6f")
	if got := VoucherCode(v); got != "8so/D+D9qkFMnlXrzZVJXeAXJx8cBqVsihu/hWyubW8=" {
		t.Fatalf("code %q", got)
	}
	if got := VoucherCheck(v); got != "1939" {
		t.Fatalf("check %q", got)
	}
	if got := FormatVoucherCode(v); got != "8so/D+D9 qkFMnlXr zZVJXeAX Jx8cBqVs ihu/hWyu bW8=" {
		t.Fatalf("grouped %q", got)
	}
	for _, s := range []string{VoucherCode(v), FormatVoucherCode(v), " " + FormatVoucherCode(v) + "\n", strings.ReplaceAll(FormatVoucherCode(v), " ", "\t")} {
		got, err := ParseVoucherCode(s)
		if err != nil || !bytes.Equal(got, v) {
			t.Fatalf("parse %q: %x %v", s, got, err)
		}
	}
	for _, bad := range []string{"", "8so/D+D9", VoucherCode(v[:31]), VoucherCode(append(v, 0)), "!" + VoucherCode(v)[1:]} {
		if _, err := ParseVoucherCode(bad); !errors.Is(err, ErrVoucherCode) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestFrameReply(t *testing.T) {
	sealed := make([]byte, 25)
	rand.Read(sealed)
	pieces, err := frameReply(payloadFormCompact, sealed, 10)
	if err != nil {
		t.Fatal(err)
	}
	// 9 bytes per piece: C 9, C 9, F 7.
	if len(pieces) != 3 || pieces[0][0] != 'C' || pieces[1][0] != 'C' || pieces[2][0] != 'F' || len(pieces[2]) != 8 {
		t.Fatalf("pieces %q", pieces)
	}
	if p, _ := frameReply(payloadFormCompact, sealed[:9], 10); len(p) != 1 || p[0][0] != 'F' {
		t.Fatalf("one piece %q", p)
	}
	if p, _ := frameReply(payloadFormLong, sealed[:10], 10); len(p) != 1 || !bytes.Equal(p[0], sealed[:10]) {
		t.Fatalf("long form %q", p)
	}
	if _, err := frameReply(payloadFormLong, sealed, 10); !errors.Is(err, ErrVoucherReply) {
		t.Fatalf("long form too big: %v", err)
	}
	if f, _ := payloadForm([]byte{0xa4}); f != payloadFormLong {
		t.Fatal("map is the long form")
	}
	if f, _ := payloadForm([]byte{0x84}); f != payloadFormCompact {
		t.Fatal("array is the compact form")
	}
	if _, err := payloadForm([]byte{0x01}); err == nil {
		t.Fatal("integer payload")
	}
}

// TestVoucherDialAcceptBytes: mint, redeem, accept, bytes both ways.
func TestVoucherDialAcceptBytes(t *testing.T) {
	w := newWorld(t)
	_, file := w.mint(t, "alice")
	client, _ := w.client(file)
	cc, sc := w.connect(t, client, "srv")
	if sc.RemoteAddr() != AddrScheme+"alice" || cc.RemoteAddr() != AddrScheme+"srv" {
		t.Fatalf("remote %q %q", sc.RemoteAddr(), cc.RemoteAddr())
	}
	payload := w.net.MaxPlaintext() - boxHeaderSize
	if caps := cc.Caps(); caps.RTTHint != RTTHint || caps.RecordSizeHint != payload {
		t.Fatalf("caps %+v", caps)
	}
	for _, n := range []int{1, payload - 1, payload, payload + 1, 3*payload + 7} {
		data := make([]byte, n)
		rand.Read(data)
		for _, dir := range []struct{ w, r transport.Conn }{{cc, sc}, {sc, cc}} {
			go dir.w.Write(data)
			if got := readN(t, dir.r, n); got != string(data) {
				t.Fatalf("%d bytes differ", n)
			}
		}
	}
	before := w.net.writes()
	cc.Write(make([]byte, 2*payload+1))
	readN(t, sc, 2*payload+1)
	if w.net.writes()-before != 3 {
		t.Fatalf("%d boxes for 2 boxes + 1 byte", w.net.writes()-before)
	}
	// The voucher is spent: it is gone from the server's list, which
	// shows the link instead, and box 0 is a tombstone.
	st, _ := w.server.Vouchers("")
	if len(st) != 1 || !st[0].Linked || st[0].Name != "alice" {
		t.Fatalf("status %+v", st)
	}
	// Close ends a pending read.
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

// TestUsedVoucherRejected: a voucher redeems once. A second client with
// the same code finds box 0 tombstoned; two racing for it get one link.
func TestUsedVoucherRejected(t *testing.T) {
	w := newWorld(t)
	_, file := w.mint(t, "alice")
	first, _ := w.client(file)
	w.connect(t, first, "srv")
	second, _ := w.client(file)
	if _, err := second.Dial(ctx(t), "srv"); !errors.Is(err, ErrVoucherSpent) {
		t.Fatalf("second redemption: %v", err)
	}

	// A race: both read box 0 before either reply lands.
	_, file = w.mint(t, "bob")
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, _ := w.client(file)
			conn, err := c.Dial(ctx(t), "srv")
			if err == nil {
				conn.Close()
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, ErrVoucherSpent):
			t.Fatalf("race: %v", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d clients redeemed one voucher (%v)", won, errs)
	}
}

// TestReconnectOverLink: later dials reuse the link without a voucher;
// what an earlier connection left unread does not leak into the next, and
// a new dial ends the server's previous connection.
func TestReconnectOverLink(t *testing.T) {
	w := newWorld(t)
	_, file := w.mint(t, "alice")
	client, _ := w.client(file)
	cc, sc := w.connect(t, client, "srv")
	// Both sides leave a box unread.
	cc.Write([]byte("stale-c"))
	sc.Write([]byte("stale-s"))
	cc.Close()
	// No voucher file needed now: the link exists.
	client.SetVoucherFile("")
	cc2, err := client.Dial(ctx(t), "srv")
	if err != nil {
		t.Fatal(err)
	}
	defer cc2.Close()
	if cc2.(*Conn).Seq() != 2 {
		t.Fatalf("seq %d", cc2.(*Conn).Seq())
	}
	go cc2.Write([]byte("fresh"))
	// The old server connection reads its stale box, then ends: the new
	// connection's first box is not its to read.
	if got := readN(t, sc, 7); got != "stale-c" {
		t.Fatalf("old conn %q", got)
	}
	if _, err := sc.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("old conn after a new dial: %v", err)
	}
	sc.Close()
	sc2, err := w.lis.Accept(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	defer sc2.Close()
	if got := readN(t, sc2, 5); got != "fresh" {
		t.Fatalf("new conn %q", got)
	}
	// The client skips the stale box of the old server connection.
	go sc2.Write([]byte("reply"))
	if got := readN(t, cc2, 5); got != "reply" {
		t.Fatalf("client %q", got)
	}
	// One connection per link at a time.
	if _, err := client.Dial(ctx(t), "srv"); !errors.Is(err, ErrLinkBusy) {
		t.Fatalf("second dial: %v", err)
	}
	// A label with neither link nor voucher.
	if _, err := client.Dial(ctx(t), "other"); !errors.Is(err, ErrNoVoucher) {
		t.Fatalf("unknown label: %v", err)
	}
}

// TestResumeAfterRestart: vouchers and links survive restarts of either
// side, including a voucher redeemed while the server was down.
func TestResumeAfterRestart(t *testing.T) {
	w := newWorld(t)
	_, file := w.mint(t, "alice")
	_, file2 := w.mint(t, "bob")
	w.lis.Close()
	// Redeemed while no listener runs.
	bob, _ := w.client(file2)
	bc, err := bob.Dial(ctx(t), "srv")
	if err != nil {
		t.Fatal(err)
	}
	go bc.Write([]byte("bob1"))
	alice, aliceStore := w.client(file)
	// The server restarts over the same store.
	w.server = NewWith(w.net, w.serverStore, testPoll)
	w.listen(t)
	bs, err := w.lis.Accept(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if bs.RemoteAddr() != AddrScheme+"bob" || readN(t, bs, 4) != "bob1" {
		t.Fatal("bob's connection")
	}
	bc.Close()
	bs.Close()
	cc, sc := w.connect(t, alice, "srv")
	cc.Write([]byte("one"))
	readN(t, sc, 3)
	sc.Write([]byte("alpha"))
	// Both restart; the client's next dial is connection 2 on the link.
	cc.Close()
	sc.Close()
	w.lis.Close()
	w.server = NewWith(w.net, w.serverStore, testPoll)
	w.listen(t)
	alice2 := NewWith(w.net, aliceStore, testPoll)
	cc2, sc2 := w.connect(t, alice2, "srv")
	if cc2.(*Conn).Seq() != 2 || sc2.(*Conn).Seq() != 2 {
		t.Fatalf("seq %d %d", cc2.(*Conn).Seq(), sc2.(*Conn).Seq())
	}
	go sc2.Write([]byte("beta"))
	if got := readN(t, cc2, 4); got != "beta" {
		t.Fatalf("after restart %q (the stale alpha must be skipped)", got)
	}
}

// TestRevoke: a revoked pending voucher cannot be redeemed; a revoked link
// is dropped by the running listener and its connection closed.
func TestRevoke(t *testing.T) {
	w := newWorld(t)
	_, file := w.mint(t, "alice")
	if _, err := w.server.MintVoucher(ctx(t), "", "alice"); !errors.Is(err, ErrVoucherExists) {
		t.Fatalf("duplicate name: %v", err)
	}
	if err := w.server.RevokeVoucher(ctx(t), "", "alice"); err != nil {
		t.Fatal(err)
	}
	c, _ := w.client(file)
	if _, err := c.Dial(ctx(t), "srv"); !errors.Is(err, ErrVoucherSpent) {
		t.Fatalf("revoked voucher: %v", err)
	}
	if err := w.server.RevokeVoucher(ctx(t), "", "alice"); !errors.Is(err, ErrUnknownVoucher) {
		t.Fatalf("revoke twice: %v", err)
	}

	_, file = w.mint(t, "bob")
	bob, _ := w.client(file)
	_, sc := w.connect(t, bob, "srv")
	if err := w.server.RevokeVoucher(ctx(t), "", "bob"); err != nil {
		t.Fatal(err)
	}
	// The listener drops the link within a poll interval: the
	// connection closes and the record stays gone.
	done := make(chan error, 1)
	go func() { _, err := sc.Read(make([]byte, 1)); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("revoked link's connection: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("revoked link still open")
	}
	time.Sleep(5 * testPoll)
	if st, _ := w.server.Vouchers(""); len(st) != 0 {
		t.Fatalf("after revoking: %+v", st)
	}
	if err := validLabel("../x"); err == nil {
		t.Fatal("path in a label")
	}
	if _, err := w.server.MintVoucher(ctx(t), "", "a/b"); !errors.Is(err, ErrLabel) {
		t.Fatalf("bad name: %v", err)
	}
}

// capBytes is every marshalled capability of a link: what must not leak.
func capBytes(t *testing.T, store *MemStore, k string) [][]byte {
	t.Helper()
	b, err := store.Load(k)
	if err != nil {
		t.Fatal(err)
	}
	var st linkState
	if err := unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	wc, _ := bacap.NewWriteCapFromBytes(st.WriteCap)
	rc, _ := bacap.ReadCapFromBytes(st.ReadCap)
	wrc, _ := wc.ReadCap().MarshalBinary()
	// The secret parts: the write cap, and both read caps.
	rcb, _ := rc.MarshalBinary()
	return [][]byte{st.WriteCap, wrc, rcb}
}

// TestSecondClientCannotTouchFirst is the regression test for the attack
// on the rendezvous design: there, a listener's address carried the write
// capability of its rendezvous stream, from which any client derived the
// read capability, read other clients' connect boxes, and took the write
// capability of the stream another client reads. Here the attacker (bob,
// a legitimate client) collects everything he holds: his voucher, his
// state, the listener's address. Every stream he can read with it holds
// none of alice's capabilities, and his junk in every stream he can write
// does not disturb her connection. Under the rendezvous design the
// address in bob's knowledge decoded to the rendezvous write capability,
// and the scan of the stream it reads would have found alice's.
func TestSecondClientCannotTouchFirst(t *testing.T) {
	w := newWorld(t)
	_, fileA := w.mint(t, "alice")
	bobVoucher, fileB := w.mint(t, "bob")
	alice, _ := w.client(fileA)
	ac, as := w.connect(t, alice, "srv")
	bob, bobStore := w.client(fileB)
	bc, bs := w.connect(t, bob, "srv")
	bc.Write([]byte("bob"))
	readN(t, bs, 3)

	secrets := append(capBytes(t, w.serverStore, key(keyLinkPrefix, DefaultListenerName, "alice")),
		capBytes(t, alice.store.(*MemStore), key(keyLinkPrefix, "srv"))...)
	// Bob's knowledge: his records, his voucher, the listener's address.
	knowledge := [][]byte{bobVoucher, []byte(w.lis.Addr())}
	for _, b := range bobStore.Records() {
		knowledge = append(knowledge, b)
	}
	for _, k := range knowledge {
		for _, s := range secrets {
			if bytes.Contains(k, s) {
				t.Fatal("bob holds one of alice's capabilities")
			}
		}
	}
	// Every stream bob can read: his voucher's and his link's.
	vwc, vrc, err := w.net.VoucherDeriveStream(ctx(t), bobVoucher)
	if err != nil {
		t.Fatal(err)
	}
	var bobLink linkState
	b, _ := bobStore.Load(key(keyLinkPrefix, "srv"))
	unmarshal(b, &bobLink)
	brc, _ := bacap.ReadCapFromBytes(bobLink.ReadCap)
	bwc, _ := bacap.NewWriteCapFromBytes(bobLink.WriteCap)
	for _, rc := range []*bacap.ReadCap{vrc, brc, bwc.ReadCap()} {
		idx := rc.GetMessageBoxIndex()
		for {
			box, next, err := w.net.Read(ctx(t), rc, idx)
			if errors.Is(err, ErrBoxNotFound) {
				break
			}
			for _, s := range secrets {
				if bytes.Contains(box, s) {
					t.Fatal("a stream bob reads holds one of alice's capabilities")
				}
			}
			idx = next
		}
	}
	// Junk in every stream bob can write, from its first box on.
	for _, wc := range []*bacap.WriteCap{vwc, bwc} {
		idx := wc.GetMessageBoxIndex()
		for range 8 {
			idx, _ = w.net.Write(ctx(t), wc, idx, bytes.Repeat([]byte{0xff}, 64))
		}
	}
	// Alice's connection carries on.
	go ac.Write([]byte("still-alice"))
	if got := readN(t, as, 11); got != "still-alice" {
		t.Fatalf("alice %q", got)
	}
	go as.Write([]byte("ok"))
	if got := readN(t, ac, 2); got != "ok" {
		t.Fatalf("alice reply %q", got)
	}
}

// TestFramedReplyOverBoxes runs a redemption on a network whose boxes are
// too small for the sealed reply in one, so it spans several pieces.
func TestFramedReplyOverBoxes(t *testing.T) {
	net := newMemNet()
	wc, _, _, _ := net.NewStream()
	m, err := net.VoucherMint(ctx(t), wc, ServerDisplayName)
	if err != nil {
		t.Fatal(err)
	}
	rc, _, _, _ := net.NewStream()
	_, rrc, _, _ := net.NewStream()
	_ = rc
	who, _ := encodeWhoReply(ClientDisplayName, rrc)
	ind, err := net.VoucherInduct(ctx(t), m.Voucher, m.Payload, who)
	if err != nil {
		t.Fatal(err)
	}
	// Room for box 0's payload, not for the reply in one box.
	net.Max = max(len(m.Payload), len(ind.SealedReply)/2) + boxHeaderSize
	if len(ind.SealedReply) <= net.Max-replyTagSize {
		t.Skipf("reply of %d bytes fits a box of %d", len(ind.SealedReply), net.Max)
	}
	w := &world{net: net, serverStore: &MemStore{}}
	w.server = NewWith(net, w.serverStore, testPoll)
	w.listen(t)
	_, file := w.mint(t, "alice")
	client, _ := w.client(file)
	cc, sc := w.connect(t, client, "srv")
	go sc.Write([]byte("framed"))
	if got := readN(t, cc, 6); got != "framed" {
		t.Fatalf("%q", got)
	}
}

func TestDeadline(t *testing.T) {
	w := newWorld(t)
	_, file := w.mint(t, "alice")
	client, _ := w.client(file)
	cc, _ := w.connect(t, client, "srv")
	cc.SetDeadline(time.Now().Add(100 * time.Millisecond))
	_, err := cc.Read(make([]byte, 1))
	var te interface{ Timeout() bool }
	if !errors.As(err, &te) || !te.Timeout() {
		t.Fatalf("deadline: %v", err)
	}
	cc.SetDeadline(time.Time{})
}

func TestFileStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := &FileStore{Dir: dir}
	k := key(keyLinkPrefix, "default", "alice")
	if _, err := s.Load(k); !errors.Is(err, ErrNoState) {
		t.Fatalf("missing: %v", err)
	}
	if err := s.Save(k, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(k, []byte("two")); err != nil {
		t.Fatal(err)
	}
	b, err := s.Load(k)
	if err != nil || string(b) != "two" {
		t.Fatalf("%q %v", b, err)
	}
	p := filepath.Join(dir, "link", "default", "alice"+stateSuffix)
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != StateFileMode {
		t.Fatalf("file %v %v", st, err)
	}
	for _, d := range []string{dir, filepath.Join(dir, "link"), filepath.Join(dir, "link", "default")} {
		if st, _ := os.Stat(d); st.Mode().Perm() != StateDirMode {
			t.Fatalf("%s mode %v", d, st.Mode())
		}
	}
	s.Save(key(keyLinkPrefix, "default", "bob"), nil)
	s.Save(key(keyLinkPrefix, "srv"), nil)
	os.WriteFile(filepath.Join(dir, "link", "default", "junk.tmp"), nil, StateFileMode)
	if names, _ := s.List(key(keyLinkPrefix, "default")); strings.Join(names, ",") != "alice,bob" {
		t.Fatalf("list %q", names)
	}
	if names, _ := s.List(key(keyVoucherPrefix, "none")); len(names) != 0 {
		t.Fatalf("list of nothing %q", names)
	}
	unlock, err := s.Lock(k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&FileStore{Dir: dir}).Lock(k); !errors.Is(err, ErrLocked) {
		t.Fatalf("second lock: %v", err)
	}
	unlock()
	if unlock, err = s.Lock(k); err != nil {
		t.Fatalf("relock: %v", err)
	}
	unlock()
	if err := s.Delete(k); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(k); err != nil {
		t.Fatal(err)
	}
}

// TestOverFileStores runs mint, redeem and a restart over file stores.
func TestOverFileStores(t *testing.T) {
	net := newMemNet()
	sdir, cdir := t.TempDir(), t.TempDir()
	w := &world{net: net}
	w.server = NewWith(net, &FileStore{Dir: sdir}, testPoll)
	w.listen(t)
	_, file := w.mint(t, "alice")
	client := NewWith(net, &FileStore{Dir: cdir}, testPoll)
	client.SetVoucherFile(file)
	cc, sc := w.connect(t, client, "srv")
	cc.Close()
	sc.Close()
	w.lis.Close()
	w.server = NewWith(net, &FileStore{Dir: sdir}, testPoll)
	w.listen(t)
	client = NewWith(net, &FileStore{Dir: cdir}, testPoll)
	cc, sc = w.connect(t, client, "srv")
	go sc.Write([]byte("again"))
	if got := readN(t, cc, 5); got != "again" {
		t.Fatalf("%q", got)
	}
}

func TestNewNeedsOptions(t *testing.T) {
	if _, err := New(transport.Options{}); !errors.Is(err, ErrNoDaemon) {
		t.Fatalf("no daemon: %v", err)
	}
	if _, err := New(transport.Options{Daemon: "/nonexistent"}); !errors.Is(err, ErrNoStateDir) {
		t.Fatalf("no state dir: %v", err)
	}
	if _, err := NewWith(newMemNet(), &MemStore{}, 0).ListenFile(nil); !errors.Is(err, ErrNoFD) {
		t.Fatal("ListenFile accepted")
	}
	if _, err := NewWith(newMemNet(), &MemStore{}, 0).Listen(context.Background(), "a b"); !errors.Is(err, ErrLabel) {
		t.Fatal("bad listener label accepted")
	}
}

// TestNoiseRecordSpansBoxes writes a u32be-framed Noise record many boxes
// long and reads it back whole.
func TestNoiseRecordSpansBoxes(t *testing.T) {
	w := newWorld(t)
	_, file := w.mint(t, "alice")
	client, _ := w.client(file)
	cc, sc := w.connect(t, client, "srv")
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
