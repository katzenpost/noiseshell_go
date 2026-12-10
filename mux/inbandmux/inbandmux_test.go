package inbandmux

import (
	"bytes"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/mux/muxtest"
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
	delay  time.Duration // added to every Write: a slow transport
	gate   atomic.Pointer[gate]
}

func (p *pipeConn) Write(b []byte) (int, error) {
	if g := p.gate.Load(); g != nil {
		g.wait()
	}
	p.writes.Add(1)
	if p.delay > 0 {
		time.Sleep(p.delay)
	}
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

func TestSuite(t *testing.T) {
	muxtest.Suite(t, func(t *testing.T) (mux.Mux, mux.Mux) {
		a, b, _, _ := pair(t, transport.Caps{RTTHint: time.Millisecond})
		return a, b
	})
}

func TestWindowExhaustionBlocksUntilCredit(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	const window = 64 * 1024
	ma.window, mb.window = window, window
	a, b := muxtest.OpenPair(t, ma, mb, "file")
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
	a, b := muxtest.OpenPair(t, ma, mb, "session")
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

func TestPingPong(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	if err := ma.Ping(muxtest.Ctx(t)); err != nil {
		t.Fatal(err)
	}
	_ = mb
}

// A short rekey interval forces rekeys during a transfer; the data must
// survive and the sender's key must have changed.
func TestTimeBasedRekey(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	ma.rekeyInterval = 20 * time.Millisecond
	a, b := muxtest.OpenPair(t, ma, mb, "file")
	var all []byte
	go func() {
		for i := 0; i < 10; i++ {
			a.Write([]byte("chunk"))
			ma.Flush()
			time.Sleep(25 * time.Millisecond)
		}
		a.CloseWrite()
	}()
	got, err := io.ReadAll(b)
	all = bytes.Repeat([]byte("chunk"), 10)
	if err != nil || !bytes.Equal(got, all) {
		t.Fatalf("%q %v", got, err)
	}
	if n := ma.rekeys.Load(); n < 5 {
		t.Fatalf("%d rekeys in 250 ms at a 20 ms interval", n)
	}
}

// TestWindowLimitedWritesFlush stresses the coalescer with writers that
// keep exhausting the credit window against a slow reader on a slow
// transport, with replies flowing back: every byte must arrive without any
// later enqueue. The coalescer used to leave the remainder of a
// full-record flush without a timer when the enqueue kicks had coalesced,
// stranding the last frames of a transfer; the deterministic reproducer of
// that is filemode.TestOverInbandmux, this test is the mux-level guard.
func TestWindowLimitedWritesFlush(t *testing.T) {
	ma, mb, conn, _ := pair(t, transport.Caps{RTTHint: time.Millisecond})
	ca, cb := muxtest.OpenPair(t, ma, mb, "t")
	conn.delay = time.Millisecond // a transport slower than the writer
	const total = 6 << 20
	got := make(chan error, 1)
	go func() {
		buf := make([]byte, 100000)
		n := 0
		for n < total {
			m, err := cb.Read(buf)
			if err != nil {
				got <- err
				return
			}
			n += m
			cb.Write(make([]byte, 16))         // a small reply per read, as a request/reply protocol would
			time.Sleep(200 * time.Microsecond) // a slow consumer, so the window runs dry
		}
		got <- nil
	}()
	go io.Copy(io.Discard, ca) // the replies, whose consumption enqueues credit frames among the data
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 2*frame.MaxPayload+44)
			for sent := 0; sent < total/8; sent += len(buf) {
				if _, err := ca.Write(buf[:min(len(buf), total/8-sent)]); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(muxtest.Timeout):
		t.Fatal("the last bytes never arrived: a flush was lost")
	}
}

// TestRemainderAfterFullRecord enqueues frames one kick at a time until a
// record is full: the coalescer sends the full record at once and must
// still send the frame left over on the clock, though no kick is pending.
func TestRemainderAfterFullRecord(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	ma.collectionDelay = 500 * time.Millisecond
	a, b := muxtest.OpenPair(t, ma, mb, "session")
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

// TestSessionExitOrder: exit_status and exit_signal come after the last
// data and eof and before close.
func TestSessionExitOrder(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{RTTHint: time.Millisecond})
	var tr muxtest.Trace
	ma.SetTrace(tr.Record)
	muxtest.SessionExitOrder(t, ma, mb, &tr)
}

// Credit is bounded by the window the peer announced, not by ours: a side
// with a small window still takes the credit of a peer with a large one.
func TestCreditBoundedByPeerWindow(t *testing.T) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	ma.mu.Lock()
	ma.window = 64 * 1024
	ma.mu.Unlock()
	a, b := muxtest.OpenPair(t, ma, mb, "file")
	payload := bytes.Repeat([]byte{7}, 4*mux.InitialWindow)
	go func() {
		a.Write(payload)
		a.CloseWrite()
	}()
	got, err := io.ReadAll(b)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("read %d bytes, err %v", len(got), err)
	}
}

// A partial batch that waits for the clock is not counted toward the
// rekey budget, and no rekey frame is queued with it.
func TestPartialBatchNotCounted(t *testing.T) {
	ma, _, _, _ := pair(t, transport.Caps{})
	b, err := frame.Marshal(&frame.Ping{})
	if err != nil {
		t.Fatal(err)
	}
	ma.mu.Lock()
	ma.rekeyInterval = 0 // every sent record would rekey
	ma.ctrl = append(ma.ctrl, b)
	ma.pendBytes += len(b)
	ma.mu.Unlock()
	if err := ma.flushRecords(false); err != nil {
		t.Fatal(err)
	}
	ma.mu.Lock()
	defer ma.mu.Unlock()
	if ma.sentSinceRekey != 0 {
		t.Fatalf("sentSinceRekey %d after a batch was put back", ma.sentSinceRekey)
	}
	if len(ma.ctrl) != 1 || !bytes.Equal(ma.ctrl[0], b) {
		t.Fatalf("pending changed: %d frames", len(ma.ctrl))
	}
}

// A tiny record size hint still leaves room for one byte of data.
func TestMaxDataAtLeastOne(t *testing.T) {
	for _, hint := range []int{1, 20, 40, 60} {
		ma, _, _, _ := pair(t, transport.Caps{RecordSizeHint: hint})
		if ma.maxData < 1 {
			t.Fatalf("hint %d: maxData %d", hint, ma.maxData)
		}
	}
}
