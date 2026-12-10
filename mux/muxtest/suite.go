package muxtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	mrand "math/rand/v2"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
)

// Factory builds two connected muxes; a is the initiator's. The factory
// registers cleanup on t.
type Factory func(t *testing.T) (a, b mux.Mux)

// Timeout bounds every wait in the suite.
const Timeout = 10 * time.Second

// BulkSize is the size of the bulk round trip.
const BulkSize = 10 << 20

// Suite runs every shared test against the factory.
func Suite(t *testing.T, f Factory) {
	t.Run("OpenBothDirectionsAndInterleave", func(t *testing.T) { testInterleave(t, f) })
	t.Run("OpenRejectedAndParams", func(t *testing.T) { testOpenRejected(t, f) })
	t.Run("RequestReply", func(t *testing.T) { testRequestReply(t, f) })
	t.Run("GlobalRequest", func(t *testing.T) { testGlobalRequest(t, f) })
	t.Run("HalfClose", func(t *testing.T) { testHalfClose(t, f) })
	t.Run("RequestOrderedAfterData", func(t *testing.T) { testRequestOrdered(t, f) })
	t.Run("LargeWrite", func(t *testing.T) { testLargeWrite(t, f) })
	t.Run("BulkRoundTrip", func(t *testing.T) { testBulk(t, f) })
	t.Run("ManyChannels", func(t *testing.T) { testManyChannels(t, f) })
	t.Run("CloseFailsEverything", func(t *testing.T) { testCloseFailsEverything(t, f) })
	t.Run("FramesAfterLocalClose", func(t *testing.T) { testFramesAfterLocalClose(t, f) })
	t.Run("OpenAbandoned", func(t *testing.T) { testOpenAbandoned(t, f) })
	t.Run("EchoAckInStreamOrder", func(t *testing.T) { testEchoAck(t, f) })
	t.Run("EchoAckPositionSerialized", func(t *testing.T) { testEchoAckStress(t, f, true) })
	t.Run("EchoAckPositionConcurrent", func(t *testing.T) { testEchoAckStress(t, f, false) })
}

// Ctx returns a context bounded by Timeout.
func Ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), Timeout)
	t.Cleanup(cancel)
	return c
}

// OpenPair opens a channel of type typ from a to b and accepts it on b.
func OpenPair(t *testing.T, a, b mux.Mux, typ string) (mux.Channel, mux.Channel) {
	t.Helper()
	type res struct {
		ch  mux.Channel
		err error
	}
	rc := make(chan res, 1)
	go func() {
		in, err := b.Accept(Ctx(t))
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
	ca, err := a.Open(Ctx(t), typ, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := <-rc
	if r.err != nil {
		t.Fatal(r.err)
	}
	return ca, r.ch
}

func testInterleave(t *testing.T, f Factory) {
	ma, mb := f(t)
	a1, b1 := OpenPair(t, ma, mb, "session")
	b2, a2 := OpenPair(t, mb, ma, "file")
	if a1.Type() != "session" || b2.Type() != "file" || b1.Type() != "session" || a2.Type() != "file" {
		t.Fatal("types")
	}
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
	// Stderr is separate from data, in both directions.
	if _, err := b1.Stderr().Write([]byte("warn")); err != nil {
		t.Fatal(err)
	}
	if _, err := a1.Stderr().Write([]byte("back")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(a1.Stderr(), buf); err != nil || string(buf) != "warn" {
		t.Fatalf("stderr %q %v", buf, err)
	}
	if _, err := io.ReadFull(b1.Stderr(), buf); err != nil || string(buf) != "back" {
		t.Fatalf("stderr %q %v", buf, err)
	}
	if a1.ID() == 0 && b1.ID() == 0 {
		t.Fatal("channel ids must not both be the control id")
	}
}

func testOpenRejected(t *testing.T, f Factory) {
	ma, mb := f(t)
	params := frame.Params{0xa1, 0x00, 0x01}
	go func() {
		in, err := mb.Accept(Ctx(t))
		if err != nil {
			t.Error(err)
			return
		}
		if !bytes.Equal(in.Params(), params) {
			t.Errorf("params %x", in.Params())
		}
		in.Reject(mux.OpenErrUnknownType, "no such type")
	}()
	_, err := ma.Open(Ctx(t), "bogus", params)
	var oe *mux.OpenError
	if !errors.As(err, &oe) || oe.Code != mux.OpenErrUnknownType || oe.Msg != "no such type" {
		t.Fatalf("want OpenError, got %v", err)
	}
	// The connection survives a rejection.
	c, d := OpenPair(t, ma, mb, "session")
	c.Write([]byte("ok"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(d, buf); err != nil {
		t.Fatal(err)
	}
}

func testRequestReply(t *testing.T, f Factory) {
	ma, mb := f(t)
	a, b := OpenPair(t, ma, mb, "session")
	go func() {
		req := <-b.Requests()
		if req.Kind != "exec" || !bytes.Equal(req.Params, frame.Params{0xa0}) {
			t.Errorf("request %+v", req)
		}
		req.Reply(true, frame.Params{0xa1, 0x01, 0x02})
		req = <-b.Requests()
		req.Reply(false, nil)
	}()
	ok, reply, err := a.Request(Ctx(t), "exec", frame.Params{0xa0})
	if err != nil || !ok || !bytes.Equal(reply, frame.Params{0xa1, 0x01, 0x02}) {
		t.Fatalf("%v %v %x", ok, err, reply)
	}
	ok, _, err = a.Request(Ctx(t), "pty", nil)
	if err != nil || ok {
		t.Fatalf("second request: %v %v", ok, err)
	}
	// Requests also flow from the acceptor to the opener.
	go func() {
		req := <-a.Requests()
		req.Reply(true, nil)
	}()
	if ok, _, err := b.Request(Ctx(t), "exit_status", nil); err != nil || !ok {
		t.Fatalf("reverse request: %v %v", ok, err)
	}
}

func testHalfClose(t *testing.T, f Factory) {
	ma, mb := f(t)
	a, b := OpenPair(t, ma, mb, "session")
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
	// Requests still work after eof in both directions.
	go func() {
		req := <-b.Requests()
		req.Reply(true, nil)
	}()
	if ok, _, err := a.Request(Ctx(t), "signal", nil); err != nil || !ok {
		t.Fatalf("request after eof: %v %v", ok, err)
	}
	// eor: a stops reading; b's writes fail once the eor arrives.
	if err := a.CloseRead(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(Timeout)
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
	deadline = time.Now().Add(Timeout)
	for {
		_, _, err := a.Request(Ctx(t), "exit_status", nil)
		if errors.Is(err, mux.ErrClosed) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("want ErrClosed, got %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The peer's Requests channel closes with the channel.
	select {
	case _, ok := <-b.Requests():
		if ok {
			t.Fatal("unexpected request")
		}
	case <-time.After(Timeout):
		t.Fatal("Requests not closed after Close")
	}
}

// A request sent after data (exit_status after the last output) must be
// delivered after that data is readable, and the data must survive the
// sender's close.
func testRequestOrdered(t *testing.T, f Factory) {
	ma, mb := f(t)
	a, b := OpenPair(t, ma, mb, "session")
	payload := bytes.Repeat([]byte("output line\n"), 1000)
	go func() {
		b.Write(payload)
		b.Stderr().Write([]byte("diag"))
		b.CloseWrite()
		b.Request(Ctx(t), "exit_status", frame.Params{0xa1, 0x00, 0x07})
		b.Close()
	}()
	var status frame.Params
	for req := range a.Requests() {
		if req.Kind == "exit_status" {
			status = req.Params
			req.Reply(true, nil)
		}
	}
	// Requests() has closed: the channel is closed on our side too, but
	// everything written before is still readable.
	got, err := io.ReadAll(a)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("len %d err %v", len(got), err)
	}
	diag, err := io.ReadAll(a.Stderr())
	if err != nil || string(diag) != "diag" {
		t.Fatalf("stderr %q %v", diag, err)
	}
	if !bytes.Equal(status, frame.Params{0xa1, 0x00, 0x07}) {
		t.Fatalf("status %x", status)
	}
}

func testLargeWrite(t *testing.T, f Factory) {
	ma, mb := f(t)
	a, b := OpenPair(t, ma, mb, "file")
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

// testBulk pushes BulkSize bytes each way at once, through a reader that
// is slower than the writer, so flow control has to engage.
func testBulk(t *testing.T, f Factory) {
	ma, mb := f(t)
	a, b := OpenPair(t, ma, mb, "file")
	data := make([]byte, BulkSize)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	pump := func(w mux.Channel) {
		defer wg.Done()
		if _, err := w.Write(data); err != nil {
			t.Error(err)
		}
		w.CloseWrite()
	}
	drain := func(r mux.Channel) {
		defer wg.Done()
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, data) {
			t.Errorf("len %d err %v", len(got), err)
		}
	}
	wg.Add(4)
	go pump(a)
	go pump(b)
	go drain(a)
	go drain(b)
	wg.Wait()
}

func testManyChannels(t *testing.T, f Factory) {
	ma, mb := f(t)
	const n = 32
	var wg sync.WaitGroup
	go func() {
		for i := 0; i < n; i++ {
			in, err := mb.Accept(Ctx(t))
			if err != nil {
				t.Error(err)
				return
			}
			ch, err := in.Accept()
			if err != nil {
				t.Error(err)
				return
			}
			go func() {
				io.Copy(ch, ch)
				ch.Close()
			}()
		}
	}()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ch, err := ma.Open(Ctx(t), "session", nil)
			if err != nil {
				t.Error(err)
				return
			}
			msg := bytes.Repeat([]byte{byte(i)}, 1000+i)
			ch.Write(msg)
			ch.CloseWrite()
			got, err := io.ReadAll(ch)
			if err != nil || !bytes.Equal(got, msg) {
				t.Errorf("channel %d: len %d err %v", i, len(got), err)
			}
			ch.Close()
		}(i)
	}
	wg.Wait()
}

func testCloseFailsEverything(t *testing.T, f Factory) {
	ma, mb := f(t)
	a, _ := OpenPair(t, ma, mb, "session")
	ma.Close()
	if _, err := a.Write([]byte("x")); !errors.Is(err, mux.ErrClosed) {
		t.Fatalf("write: %v", err)
	}
	if _, err := ma.Open(Ctx(t), "session", nil); !errors.Is(err, mux.ErrClosed) {
		t.Fatalf("open: %v", err)
	}
	// The peer sees the connection go away.
	if _, err := mb.Accept(Ctx(t)); err == nil {
		t.Fatal("accept on dead mux")
	}
}

// A locally closed channel may still receive the peer's frames until the
// peer's close arrives; they must not kill the connection.
func testFramesAfterLocalClose(t *testing.T, f Factory) {
	for i := 0; i < 10; i++ {
		ma, mb := f(t)
		a, b := OpenPair(t, ma, mb, "session")
		go func() {
			b.Write([]byte("late data"))
			b.Stderr().Write([]byte("late err"))
			// No Ctx(t): this goroutine may outlive the iteration.
			b.Request(context.Background(), "exit_status", nil)
			b.CloseWrite()
		}()
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		// The connection is still fine: a new channel works.
		c, d := OpenPair(t, ma, mb, "session")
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

// An Open whose context is cancelled after the open went out but before
// the peer answered still completes on the peer; the mux closes it and the
// acceptor's channel ends.
func testOpenAbandoned(t *testing.T, f Factory) {
	ma, mb := f(t)
	cctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opened := make(chan struct{})
	accepted := make(chan mux.Channel, 1)
	go func() {
		in, err := mb.Accept(Ctx(t))
		if err != nil {
			t.Error(err)
			accepted <- nil
			return
		}
		cancel()
		<-opened
		ch, err := in.Accept()
		if err != nil {
			t.Error(err)
			accepted <- nil
			return
		}
		accepted <- ch
	}()
	_, err := ma.Open(cctx, "session", nil)
	close(opened)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	ch := <-accepted
	if ch == nil {
		t.FailNow()
	}
	if _, err := io.ReadAll(ch); err != nil {
		t.Fatalf("abandoned channel must end with EOF, got %v", err)
	}
	c, d := OpenPair(t, ma, mb, "session")
	c.Write([]byte("ok"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(d, buf); err != nil {
		t.Fatal(err)
	}
}

func testGlobalRequest(t *testing.T, f Factory) {
	ma, mb := f(t)
	// Both directions, with and without params, answered true and false;
	// an unanswered kind is the application's business (it answers false).
	go func() {
		req := <-mb.Globals()
		if req.Kind != "tcpip_forward" || !bytes.Equal(req.Params, frame.Params{0xa0}) {
			t.Errorf("global %+v", req)
		}
		req.Reply(true, frame.Params{0xa1, 0x00, 0x19, 0x1f, 0x90})
		req = <-mb.Globals()
		req.Reply(false, nil)
	}()
	ok, reply, err := ma.Global(Ctx(t), "tcpip_forward", frame.Params{0xa0})
	if err != nil || !ok || !bytes.Equal(reply, frame.Params{0xa1, 0x00, 0x19, 0x1f, 0x90}) {
		t.Fatalf("%v %v %x", ok, err, reply)
	}
	ok, _, err = ma.Global(Ctx(t), "bogus", nil)
	if err != nil || ok {
		t.Fatalf("refused global: %v %v", ok, err)
	}
	go func() {
		req := <-ma.Globals()
		req.Reply(true, nil)
	}()
	if ok, _, err := mb.Global(Ctx(t), "cancel_tcpip_forward", nil); err != nil || !ok {
		t.Fatalf("reverse global: %v %v", ok, err)
	}
	// A global request is independent of channels: one open and in use.
	a, b := OpenPair(t, ma, mb, "session")
	go func() {
		req := <-mb.Globals()
		req.Reply(true, nil)
	}()
	if ok, _, err := ma.Global(Ctx(t), "x", nil); err != nil || !ok {
		t.Fatal(err)
	}
	a.Write([]byte("hi"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(b, buf); err != nil {
		t.Fatal(err)
	}
	// Closing the mux closes Globals and fails a waiting Global.
	ma.Close()
	if _, ok := <-ma.Globals(); ok {
		t.Fatal("Globals open after Close")
	}
	if _, _, err := ma.Global(Ctx(t), "x", nil); err == nil {
		t.Fatal("Global after Close succeeded")
	}
}

// testEchoAck: echo_ack markers reach ReadEchoAck at their place in the
// data stream, one with no data after it included, and plain Read skips
// them (phase 5b).
func testEchoAck(t *testing.T, f Factory) {
	ma, mb := f(t)
	a, b := OpenPair(t, ma, mb, "session")
	a.Write([]byte("ab"))
	a.EchoAck(5)
	a.Write([]byte("cd"))
	a.EchoAck(7)
	ma.Flush()
	buf := make([]byte, 64)
	type step struct {
		data string
		ack  uint64
	}
	var got []step
	for total := 0; total < 4 || len(got) == 0 || got[len(got)-1].ack != 7; {
		n, ack, err := b.ReadEchoAck(buf)
		if err != nil {
			t.Fatal(err)
		}
		total += n
		got = append(got, step{string(buf[:n]), ack})
	}
	// Reads may split the data further, but never across a marker.
	var data string
	var acks []uint64
	for _, s := range got {
		data += s.data
		if s.ack != 0 {
			acks = append(acks, s.ack)
			if (s.ack == 5 && data != "ab") || (s.ack == 7 && data != "abcd") {
				t.Fatalf("ack %d after %q: %v", s.ack, data, got)
			}
		}
	}
	if data != "abcd" || len(acks) != 2 {
		t.Fatalf("%q %v", data, acks)
	}
	a.Write([]byte("e"))
	a.EchoAck(9)
	a.Write([]byte("f"))
	ma.Flush()
	if _, err := io.ReadFull(b, buf[:2]); err != nil || string(buf[:2]) != "ef" {
		t.Fatalf("%q %v", buf[:2], err)
	}
}

// Echo stress parameters: writes of up to EchoStressMaxWrite bytes (more
// than a frame, so one Write is several frames) and an ack after every
// few writes, EchoStressWrites in all.
const (
	EchoStressWrites   = 300
	EchoStressMaxWrite = frame.MaxPayload + frame.MaxPayload/2
	EchoStressMaxRead  = 3 * frame.MaxPayload
	echoStressYield    = 4 // 1 in this many steps yields the processor
)

// testEchoAckStress: an echo_ack is positioned in the data stream exactly
// after the data written before it (review item 1 on PR #16). A writer
// and an acker run concurrently with random sizes and yields, and the
// reader checks each acknowledgement it sees against the sender's count
// of bytes written when it was sent. serialized is the session server's
// discipline (writes and acks under one lock): the position must be
// exact. Without it an ack may fall inside a Write in progress, and its
// position must lie between the bytes whose Write had returned when
// EchoAck began and those whose Write had begun when it returned.
func testEchoAckStress(t *testing.T, f Factory, serialized bool) {
	ma, mb := f(t)
	a, b := OpenPair(t, ma, mb, "session")
	type bounds struct{ lo, hi uint64 }
	var (
		mu               sync.Mutex // serialised mode: writes and acks
		cmu              sync.Mutex // the counters and pos
		begun, completed uint64
		pos              = map[uint64]bounds{}
		writing          = make(chan struct{})
	)
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	r := mrand.New(mrand.NewPCG(seed, 1))
	sizes := make([]int, EchoStressWrites)
	var total uint64
	for i := range sizes {
		sizes[i] = 1 + r.IntN(EchoStressMaxWrite)
		total += uint64(sizes[i])
	}
	errc := make(chan error, 2)
	go func() { // the writer
		defer close(writing)
		buf := make([]byte, EchoStressMaxWrite)
		wr := mrand.New(mrand.NewPCG(seed, 2))
		for _, n := range sizes {
			if serialized {
				mu.Lock()
			}
			cmu.Lock()
			begun += uint64(n)
			cmu.Unlock()
			_, err := a.Write(buf[:n])
			cmu.Lock()
			completed += uint64(n)
			cmu.Unlock()
			if serialized {
				mu.Unlock()
			}
			if err != nil {
				errc <- err
				return
			}
			if wr.IntN(echoStressYield) == 0 {
				runtime.Gosched()
			}
		}
		errc <- nil
	}()
	var lastSeq uint64
	go func() { // the acker
		ar := mrand.New(mrand.NewPCG(seed, 3))
		for seq := uint64(1); ; seq++ {
			select {
			case <-writing:
				// A last one after everything.
				cmu.Lock()
				pos[seq] = bounds{completed, completed}
				lastSeq = seq
				cmu.Unlock()
				errc <- a.EchoAck(seq)
				ma.Flush()
				return
			default:
			}
			if serialized {
				mu.Lock()
			}
			cmu.Lock()
			lo := completed
			cmu.Unlock()
			err := a.EchoAck(seq)
			cmu.Lock()
			pos[seq] = bounds{lo, begun}
			cmu.Unlock()
			if serialized {
				mu.Unlock()
			}
			if err != nil {
				errc <- err
				return
			}
			if ar.IntN(echoStressYield) != 0 {
				runtime.Gosched()
			} else {
				time.Sleep(time.Duration(ar.IntN(int(time.Millisecond))))
			}
		}
	}()
	rr := mrand.New(mrand.NewPCG(seed, 4))
	buf := make([]byte, EchoStressMaxRead)
	var read, last uint64
	acks := 0
	for read < total || last == 0 || func() bool { cmu.Lock(); defer cmu.Unlock(); return lastSeq == 0 || last != lastSeq }() {
		n, ack, err := b.ReadEchoAck(buf[:1+rr.IntN(EchoStressMaxRead)])
		if err != nil {
			t.Fatalf("read at %d: %v", read, err)
		}
		read += uint64(n)
		if ack == 0 {
			continue
		}
		acks++
		if ack <= last {
			t.Fatalf("ack %d after %d", ack, last)
		}
		last = ack
		cmu.Lock()
		p, ok := pos[ack]
		cmu.Unlock()
		if !ok {
			// The acker records pos just after EchoAck returns; the
			// reader can be faster.
			for !ok {
				runtime.Gosched()
				cmu.Lock()
				p, ok = pos[ack]
				cmu.Unlock()
			}
		}
		if serialized && p.lo != p.hi {
			t.Fatalf("serialised ack %d with bounds %v", ack, p)
		}
		if read < p.lo || read > p.hi {
			t.Fatalf("ack %d reported after %d bytes, sent between %d and %d", ack, read, p.lo, p.hi)
		}
	}
	for range 2 {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
	if read != total {
		t.Fatalf("read %d of %d", read, total)
	}
	t.Logf("%d acks seen", acks)
}
