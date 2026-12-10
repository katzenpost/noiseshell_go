//go:build pigeonhole

package thinclient_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/internal/testutil"
	"github.com/katzenpost/noiseshell_go/thinclient"
	"github.com/katzenpost/noiseshell_go/thinclient/thintest"
)

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return c
}

// daemon starts a fake kpclientd on a unix socket and a client to it.
func daemon(t *testing.T, d *thintest.Daemon) (*thintest.Daemon, *thinclient.Client) {
	t.Helper()
	if d == nil {
		d = &thintest.Daemon{}
	}
	if err := d.Listen(testutil.ShortTempDir(t)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	c, err := d.Dial(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return d, c
}

func seed(t *testing.T) []byte {
	s := make([]byte, thinclient.SeedLength)
	rand.Read(s)
	return s
}

func TestHandshake(t *testing.T) {
	d, c := daemon(t, &thintest.Daemon{PKIDocument: []byte("doc")})
	if !c.IsConnected() {
		t.Fatal("not connected")
	}
	if g := c.PigeonholeGeometry(); g == nil || g.MaxPlaintextPayloadLength != thintest.DefaultMaxPlaintext {
		t.Fatalf("geometry %+v", g)
	}
	if g := c.SphinxGeometry(); g == nil || g.UserForwardPayloadLength != thintest.DefaultUserForwardPayloadLength {
		t.Fatalf("sphinx %+v", g)
	}
	if string(c.PKIDocument()) != "doc" || c.DaemonInstanceToken() != d.InstanceToken {
		t.Fatal("handshake data")
	}
	if c.Resumed() || len(c.AppID()) == 0 {
		t.Fatalf("resumed %v app %x", c.Resumed(), c.AppID())
	}
	// The first request was our SessionToken with our instance token.
	reqs := d.Requests()
	if len(reqs) != 1 || reqs[0].SessionToken == nil || reqs[0].SessionToken.ClientInstanceToken != c.InstanceToken() {
		t.Fatalf("requests %+v", reqs)
	}
	// A second client with its own token is not resumed; the daemon knows
	// the first token again.
	c2, err := d.Dial(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if c2.Resumed() {
		t.Fatal("fresh client resumed")
	}
	// Close sends ThinClose.
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	<-c.Done()
	if !errors.Is(c.Err(), thinclient.ErrClosed) {
		t.Fatalf("err after close: %v", c.Err())
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		reqs = d.Requests()
		if reqs[len(reqs)-1].ThinClose != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no ThinClose")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Requests after Close fail at once.
	if _, _, _, err := c.NewKeypair(ctx(t), seed(t)); !errors.Is(err, thinclient.ErrClosed) {
		t.Fatalf("after close: %v", err)
	}
}

func TestHandshakeOfflineAndEvents(t *testing.T) {
	d, c := daemon(t, &thintest.Daemon{Offline: true})
	if c.IsConnected() {
		t.Fatal("offline daemon connected")
	}
	// Offline, requests without mixnet traffic still work.
	if _, _, _, err := c.NewKeypair(ctx(t), seed(t)); err != nil {
		t.Fatal(err)
	}
	d.SetConnected(true)
	deadline := time.Now().Add(5 * time.Second)
	for !c.IsConnected() {
		if time.Now().After(deadline) {
			t.Fatal("status event not applied")
		}
		time.Sleep(5 * time.Millisecond)
	}
	d.Broadcast(&thinclient.Response{NewPKIDocumentEvent: &thinclient.NewPKIDocumentEvent{Payload: []byte("later")}})
	for string(c.PKIDocument()) != "later" {
		if time.Now().After(deadline) {
			t.Fatal("PKI event not applied")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// An unsolicited reply nobody waits for, and an empty response, are
	// ignored.
	d.Broadcast(&thinclient.Response{NewKeypairReply: &thinclient.NewKeypairReply{QueryID: &thinclient.QueryID{1}}})
	d.Broadcast(&thinclient.Response{})
	if _, _, _, err := c.NewKeypair(ctx(t), seed(t)); err != nil {
		t.Fatal(err)
	}
}

func TestHandshakeRejectsOldDaemon(t *testing.T) {
	d := &thintest.Daemon{NoGeometry: true}
	if err := d.Listen(testutil.ShortTempDir(t)); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Dial(ctx(t)); !errors.Is(err, thinclient.ErrIncompatibleDaemon) {
		t.Fatalf("old daemon: %v", err)
	}
}

func TestHandshakeTimeoutAndGarbage(t *testing.T) {
	// A server that says nothing: the context's deadline ends Dial.
	l, err := net.Listen("unix", testutil.ShortTempDir(t)+"/mute.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(2 * time.Second)
		}
	}()
	cx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := thinclient.Dial(cx, l.Addr().String()); err == nil || !errors.Is(err, thinclient.ErrHandshake) {
		t.Fatalf("mute daemon: %v", err)
	}
	// A server that sends only events never wanted: MaxHandshakeMessages
	// ends the handshake.
	a, b := net.Pipe()
	go func() {
		for i := 0; i < thinclient.MaxHandshakeMessages+1; i++ {
			if thinclient.WriteFrame(b, &thinclient.Response{}) != nil {
				return
			}
		}
	}()
	if _, err := thinclient.Handshake(ctx(t), a); !errors.Is(err, thinclient.ErrHandshake) {
		t.Fatalf("garbage: %v", err)
	}
	a.Close()
	// No daemon at all.
	if _, err := thinclient.Dial(ctx(t), testutil.ShortTempDir(t)+"/none.sock"); err == nil {
		t.Fatal("dialed nothing")
	}
}

func TestPigeonholeRoundTrip(t *testing.T) {
	d, c := daemon(t, nil)
	cx := ctx(t)
	wc, rc, first, err := c.NewKeypair(cx, seed(t))
	if err != nil {
		t.Fatal(err)
	}
	// Deterministic in the seed, like the daemon's.
	s := seed(t)
	wc1, _, _, err := c.NewKeypair(cx, s)
	if err != nil {
		t.Fatal(err)
	}
	wc2, _, _, _ := c.NewKeypair(cx, s)
	b1, _ := wc1.MarshalBinary()
	b2, _ := wc2.MarshalBinary()
	if !bytes.Equal(b1, b2) {
		t.Fatal("seed not deterministic")
	}
	if _, _, _, err := c.NewKeypair(cx, []byte("short")); !errors.Is(err, thinclient.ErrBadArgument) {
		t.Fatalf("short seed: %v", err)
	}

	// Read of an unwritten box, without retry: ErrBoxIDNotFound.
	renv, err := c.EncryptRead(cx, rc, first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartResendingEncryptedMessage(cx, rc, nil, first, renv, thinclient.ResendOptions{NoRetryOnBoxIDNotFound: true}); !errors.Is(err, thinclient.ErrBoxIDNotFound) {
		t.Fatalf("unwritten box: %v", err)
	}
	// Write, then read.
	wenv, err := c.EncryptWrite(cx, []byte("hello"), wc, first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartResendingEncryptedMessage(cx, nil, wc, nil, wenv, thinclient.ResendOptions{}); err != nil {
		t.Fatal(err)
	}
	if got, _, ok := d.Box(rc, first); !ok || string(got) != "hello" {
		t.Fatalf("stored %q %v", got, ok)
	}
	res, err := c.StartResendingEncryptedMessage(cx, rc, nil, first, renv, thinclient.ResendOptions{NoRetryOnBoxIDNotFound: true})
	if err != nil || string(res.Plaintext) != "hello" {
		t.Fatalf("read %v %v", res, err)
	}
	// A second write of the box is an idempotent success, unless asked
	// otherwise.
	if _, err := c.StartResendingEncryptedMessage(cx, nil, wc, nil, wenv, thinclient.ResendOptions{}); err != nil {
		t.Fatalf("idempotent write: %v", err)
	}
	if _, err := c.StartResendingEncryptedMessage(cx, nil, wc, nil, wenv, thinclient.ResendOptions{NoIdempotentBoxAlreadyExists: true}); !errors.Is(err, thinclient.ErrBoxAlreadyExists) {
		t.Fatalf("existing box: %v", err)
	}
	// Indices agree: the daemon's next is the envelope's next.
	next, err := c.NextMessageBoxIndex(cx, first)
	if err != nil {
		t.Fatal(err)
	}
	nb, _ := next.MarshalBinary()
	eb, _ := wenv.NextMessageBoxIndex.MarshalBinary()
	if !bytes.Equal(nb, eb) {
		t.Fatal("next index differs")
	}
	// A tombstone: an empty write, read back as ErrTombstone.
	tenv, err := c.EncryptWrite(cx, nil, wc, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartResendingEncryptedMessage(cx, nil, wc, nil, tenv, thinclient.ResendOptions{}); err != nil {
		t.Fatal(err)
	}
	renv2, _ := c.EncryptRead(cx, rc, next)
	if _, err := c.StartResendingEncryptedMessage(cx, rc, nil, next, renv2, thinclient.ResendOptions{NoRetryOnBoxIDNotFound: true}); !errors.Is(err, thinclient.ErrTombstone) {
		t.Fatalf("tombstone: %v", err)
	}
	// Argument checks.
	if _, err := c.StartResendingEncryptedMessage(cx, rc, wc, nil, renv, thinclient.ResendOptions{}); !errors.Is(err, thinclient.ErrBadArgument) {
		t.Fatalf("both caps: %v", err)
	}
	if _, err := c.EncryptRead(cx, nil, first); !errors.Is(err, thinclient.ErrBadArgument) {
		t.Fatal("nil read cap")
	}
	if _, err := c.EncryptWrite(cx, nil, nil, first); !errors.Is(err, thinclient.ErrBadArgument) {
		t.Fatal("nil write cap")
	}
	if _, err := c.NextMessageBoxIndex(cx, nil); !errors.Is(err, thinclient.ErrBadArgument) {
		t.Fatal("nil index")
	}
	if err := c.CancelResendingEncryptedMessage(cx, nil); !errors.Is(err, thinclient.ErrBadArgument) {
		t.Fatal("nil hash")
	}
	// A plaintext over the box size is refused by the daemon.
	if _, err := c.EncryptWrite(cx, make([]byte, thintest.DefaultMaxPlaintext+1), wc, next); !errors.Is(err, thinclient.ThinError(thinclient.ThinClientErrorPayloadTooLarge)) {
		t.Fatalf("oversize: %v", err)
	}
}

func TestResendCancel(t *testing.T) {
	d, c := daemon(t, &thintest.Daemon{Latency: 50 * time.Millisecond})
	cx := ctx(t)
	wc, rc, first, err := c.NewKeypair(cx, seed(t))
	if err != nil {
		t.Fatal(err)
	}
	renv, err := c.EncryptRead(cx, rc, first)
	if err != nil {
		t.Fatal(err)
	}
	// A read that retries blocks until cancelled: ErrCancelled.
	done := make(chan error, 1)
	go func() {
		_, err := c.StartResendingEncryptedMessage(cx, rc, nil, first, renv, thinclient.ResendOptions{})
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := c.CancelResendingEncryptedMessage(cx, renv.EnvelopeHash); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, thinclient.ErrCancelled) {
		t.Fatalf("cancelled read: %v", err)
	}
	// A caller whose context ends gets ctx.Err(); the daemon is told to
	// stop (a CancelResendingEncryptedMessage follows the start).
	wenv, _ := c.EncryptWrite(cx, []byte("x"), wc, first)
	short, cancel := context.WithTimeout(cx, 10*time.Millisecond)
	defer cancel()
	if _, err := c.StartResendingEncryptedMessage(short, nil, wc, nil, wenv, thinclient.ResendOptions{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ctx: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var started, cancelled bool
		for _, r := range d.Requests() {
			if r.StartResendingEncryptedMessage != nil && *r.StartResendingEncryptedMessage.EnvelopeHash == *wenv.EnvelopeHash {
				started = true
			}
			if r.CancelResendingEncryptedMessage != nil && *r.CancelResendingEncryptedMessage.EnvelopeHash == *wenv.EnvelopeHash {
				cancelled = true
			}
		}
		if started && cancelled {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no cancel after the context ended")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Cancelling nothing is fine.
	if err := c.CancelResendingEncryptedMessage(cx, &[32]byte{9}); err != nil {
		t.Fatal(err)
	}
}

func TestCopyCommand(t *testing.T) {
	d, c := daemon(t, nil)
	cx := ctx(t)
	wc, rc, first, err := c.NewKeypair(cx, seed(t))
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 2500)
	rand.Read(payload)
	envs, next, err := c.CreateCourierEnvelopesFromPayload(cx, payload, wc, first, true, true)
	if err != nil || len(envs) != 3 {
		t.Fatalf("%d envelopes %v", len(envs), err)
	}
	// Write the envelopes to a temporary stream and have them copied.
	twc, _, tidx, err := c.NewKeypair(cx, seed(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range envs {
		env, err := c.EncryptWrite(cx, e, twc, tidx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.StartResendingEncryptedMessage(cx, nil, twc, nil, env, thinclient.ResendOptions{}); err != nil {
			t.Fatal(err)
		}
		tidx = env.NextMessageBoxIndex
	}
	if err := c.StartResendingCopyCommand(cx, twc); err != nil {
		t.Fatal(err)
	}
	// The destination stream holds the payload across three boxes, and
	// next is the index after them.
	var got []byte
	idx := first
	for i := 0; i < 3; i++ {
		b, tomb, ok := d.Box(rc, idx)
		if !ok || tomb {
			t.Fatalf("box %d missing", i)
		}
		got = append(got, b...)
		idx, _ = idx.NextIndex()
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("copied payload differs")
	}
	ib, _ := idx.MarshalBinary()
	nb, _ := next.MarshalBinary()
	if !bytes.Equal(ib, nb) {
		t.Fatal("next dest index differs")
	}
	// An empty temporary stream fails as a copy command failure.
	ewc, _, _, _ := c.NewKeypair(cx, seed(t))
	if err := c.StartResendingCopyCommand(cx, ewc); !errors.Is(err, thinclient.ErrCopyCommandFailed) {
		t.Fatalf("empty copy: %v", err)
	}
	h, err := thinclient.WriteCapHash(ewc)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CancelResendingCopyCommand(cx, h); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.CreateCourierEnvelopesFromPayload(cx, payload, nil, first, true, true); !errors.Is(err, thinclient.ErrBadArgument) {
		t.Fatal("nil dest")
	}
	if err := c.StartResendingCopyCommand(cx, nil); !errors.Is(err, thinclient.ErrBadArgument) {
		t.Fatal("nil cap")
	}
}

func TestConcurrentRequests(t *testing.T) {
	d, c := daemon(t, &thintest.Daemon{Latency: 20 * time.Millisecond})
	cx := ctx(t)
	wc, rc, first, err := c.NewKeypair(cx, seed(t))
	if err != nil {
		t.Fatal(err)
	}
	// Many writers and readers on one connection at once: every reply
	// reaches the request that made it.
	const n = 8
	cur := first
	var wg sync.WaitGroup
	errs := make(chan error, 2*n)
	for i := 0; i < n; i++ {
		wg.Add(2)
		msg := []byte{byte(i)}
		this := cur
		go func() {
			defer wg.Done()
			env, err := c.EncryptWrite(cx, msg, wc, this)
			if err == nil {
				_, err = c.StartResendingEncryptedMessage(cx, nil, wc, nil, env, thinclient.ResendOptions{})
			}
			errs <- err
		}()
		go func() {
			defer wg.Done()
			env, err := c.EncryptRead(cx, rc, this)
			if err == nil {
				var res *thinclient.ResendResult
				res, err = c.StartResendingEncryptedMessage(cx, rc, nil, this, env, thinclient.ResendOptions{})
				if err == nil && !bytes.Equal(res.Plaintext, msg) {
					err = errors.New("wrong plaintext")
				}
			}
			errs <- err
		}()
		cur, _ = cur.NextIndex()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if d.Writes() != n {
		t.Fatalf("%d writes", d.Writes())
	}
}

func TestDaemonGone(t *testing.T) {
	d, c := daemon(t, &thintest.Daemon{Latency: 200 * time.Millisecond})
	cx := ctx(t)
	wc, _, first, err := c.NewKeypair(cx, seed(t))
	if err != nil {
		t.Fatal(err)
	}
	env, _ := c.EncryptWrite(cx, []byte("x"), wc, first)
	done := make(chan error, 1)
	go func() {
		_, err := c.StartResendingEncryptedMessage(cx, nil, wc, nil, env, thinclient.ResendOptions{})
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	d.Shutdown()
	if err := <-done; !errors.Is(err, thinclient.ErrClosed) {
		t.Fatalf("pending request on shutdown: %v", err)
	}
	<-c.Done()
	if err := c.Err(); !errors.Is(err, thinclient.ErrClosed) || err.Error() != "thinclient: connection closed: daemon shut down" {
		t.Fatalf("err %v", err)
	}
	if _, _, _, err := c.NewKeypair(cx, seed(t)); !errors.Is(err, thinclient.ErrClosed) {
		t.Fatalf("after shutdown: %v", err)
	}
}

func TestDisconnectWithoutShutdown(t *testing.T) {
	d, c := daemon(t, nil)
	d.Disconnect()
	<-c.Done()
	if err := c.Err(); !errors.Is(err, thinclient.ErrClosed) || err.Error() == "thinclient: connection closed: daemon shut down" {
		t.Fatalf("err %v", err)
	}
	// Close after the daemon left is quiet.
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWrongReplyKind(t *testing.T) {
	// A daemon that answers a NewKeypair with another reply carrying the
	// same QueryID.
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		defer b.Close()
		geo := thinclient.PigeonholeGeometry{MaxPlaintextPayloadLength: 1}
		thinclient.WriteFrame(b, &thinclient.Response{ConnectionStatusEvent: &thinclient.ConnectionStatusEvent{IsConnected: true, PigeonholeGeometry: &geo, SphinxGeometry: &thinclient.SphinxGeometry{}}})
		thinclient.WriteFrame(b, &thinclient.Response{NewPKIDocumentEvent: &thinclient.NewPKIDocumentEvent{}})
		var req thinclient.Request
		if thinclient.ReadFrame(b, &req) != nil || req.SessionToken == nil {
			return
		}
		thinclient.WriteFrame(b, &thinclient.Response{SessionTokenReply: &thinclient.SessionTokenReply{}})
		if thinclient.ReadFrame(b, &req) != nil || req.NewKeypair == nil {
			return
		}
		thinclient.WriteFrame(b, &thinclient.Response{EncryptReadReply: &thinclient.EncryptReadReply{QueryID: req.NewKeypair.QueryID}})
		thinclient.ReadFrame(b, &req)
	}()
	c, err := thinclient.Handshake(ctx(t), a)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, _, _, err := c.NewKeypair(ctx(t), seed(t)); !errors.Is(err, thinclient.ErrWrongReply) {
		t.Fatalf("wrong reply: %v", err)
	}
}

func TestTCPAddress(t *testing.T) {
	d := &thintest.Daemon{}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			d.Serve(c)
		}
	}()
	c, err := thinclient.Dial(ctx(t), thinclient.AddrPrefixTCP+l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
