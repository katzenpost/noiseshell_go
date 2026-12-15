package quic

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"

	"github.com/katzenpost/noiseshell_go/internal/udprelay"
	"github.com/katzenpost/noiseshell_go/transport"
)

// relayedPair is a dialed and an accepted Conn whose packets all pass
// through a relay, the server built with serverOpts.
func relayedPair(t *testing.T, serverOpts transport.Options) (*Conn, *Conn, *udprelay.Relay) {
	t.Helper()
	str, err := New(serverOpts)
	if err != nil {
		t.Fatal(err)
	}
	ctr, err := New(transport.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	l, err := str.Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	r := udprelay.New(t, l.Addr())
	accepted := make(chan transport.Conn, 1)
	go func() {
		c, err := l.Accept(ctx)
		if err != nil {
			t.Error(err)
		}
		accepted <- c
	}()
	c, err := ctr.Dial(ctx, r.Addr())
	if err != nil {
		t.Fatal(err)
	}
	s := <-accepted
	if s == nil {
		t.FailNow()
	}
	t.Cleanup(func() { c.Close(); s.Close() })
	return c.(*Conn), s.(*Conn), r
}

// echoOnce writes msg on the client's control stream and reads it back
// from the server's, within d.
func echoOnce(t *testing.T, c, s *Conn, msg []byte, d time.Duration) {
	t.Helper()
	c.SetDeadline(time.Now().Add(d))
	s.SetDeadline(time.Now().Add(d))
	defer c.SetDeadline(time.Time{})
	defer s.SetDeadline(time.Time{})
	if _, err := c.Write(msg); err != nil {
		t.Fatalf("client write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(s, got); err != nil {
		t.Fatalf("server read: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("server read %q, want %q", got, msg)
	}
	if _, err := s.Write(msg); err != nil {
		t.Fatalf("server write: %v", err)
	}
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("client read: %v", err)
	}
}

// roamUntil calls Migrate the way the client's heartbeat does, each try
// bounded by try, until one succeeds or ctx ends; it returns the number
// of failed tries.
func roamUntil(ctx context.Context, c *Conn, try time.Duration) (int, error) {
	failed := 0
	for {
		rctx, cancel := context.WithTimeout(ctx, try)
		err := c.Migrate(rctx, "127.0.0.1:0")
		cancel()
		if err == nil {
			return failed, nil
		}
		if ctx.Err() != nil {
			return failed, err
		}
		failed++
	}
}

// outageLength is the simulated outage: longer than the time every
// keepalive and retransmission gets lost, and with enough failed
// migrations to spend the client's spare connection ids several times
// over (quic-go keeps four).
const outageLength = 4 * time.Second

// TestSurvivesOutage: with the default idle timeout, a connection whose
// every packet is dropped for outageLength while the client keeps trying
// to roam, as the heartbeat does, is still there when the network comes
// back: the next migration succeeds and the control stream carries data
// both ways. Under the old 2-minute MaxIdleTimeout an outage that long
// (scaled) would have closed it; TestIdleTimeoutEndsConnection shows a
// short configured limit does.
func TestSurvivesOutage(t *testing.T) {
	c, s, r := relayedPair(t, transport.Options{})
	echoOnce(t, c, s, []byte("before"), 5*time.Second)

	r.Down(true)
	octx, ocancel := context.WithTimeout(context.Background(), outageLength)
	failed, _ := roamUntil(octx, c, 200*time.Millisecond)
	ocancel()
	if failed < 8 {
		t.Fatalf("only %d migrations tried during the outage", failed)
	}
	r.Down(false)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := roamUntil(ctx, c, time.Second); err != nil {
		t.Fatalf("migrating after the outage: %v", err)
	}
	echoOnce(t, c, s, []byte("after"), 10*time.Second)
	if err := context.Cause(s.qc.Context()); err != nil {
		t.Fatalf("server connection ended: %v", err)
	}
	// Every try probed from the same socket: an outage of hours opens
	// one, not one per try.
	c.pathsMu.Lock()
	n := len(c.paths)
	c.pathsMu.Unlock()
	if n != 1 {
		t.Fatalf("%d sockets kept after %d failed migrations, want 1", n, failed)
	}
}

// TestFailedMigrateKeepsConnection: a migration whose probe never gets an
// answer leaves the connection as it was (quic-go registered it on the
// probing socket, so closing that socket used to end it), and the
// connection carries on on its old path once packets flow again.
func TestFailedMigrateKeepsConnection(t *testing.T) {
	c, s, r := relayedPair(t, transport.Options{})
	echoOnce(t, c, s, []byte("before"), 5*time.Second)
	r.Down(true)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	err := c.Migrate(ctx, "127.0.0.1:0")
	cancel()
	if err == nil {
		t.Fatal("migrate succeeded with every packet dropped")
	}
	if err := context.Cause(c.qc.Context()); err != nil {
		t.Fatalf("client connection ended by a failed migration: %v", err)
	}
	r.Down(false)
	echoOnce(t, c, s, []byte("after"), 10*time.Second)
}

// TestIdleTimeoutEndsConnection: a server configured with a short
// IdleTimeout closes the connection after that long without a packet
// from the vanished client: not much sooner, and long before the year of
// the default.
func TestIdleTimeoutEndsConnection(t *testing.T) {
	const limit = time.Second
	// slack allows for quic-go's timer and clock granularity: its idle
	// deadline runs from the last packet, read on its own clock, and was
	// seen to fire 0.6 ms short of a limit measured from here.
	const slack = 100 * time.Millisecond
	c, s, r := relayedPair(t, transport.Options{IdleTimeout: limit})
	echoOnce(t, c, s, []byte("before"), 5*time.Second)
	r.Down(true)
	start := time.Now()
	select {
	case <-s.qc.Context().Done():
	case <-time.After(10 * limit):
		t.Fatal("server connection outlived its idle timeout")
	}
	if e := time.Since(start); e < limit-slack {
		t.Fatalf("server connection ended after %v, before its idle timeout of %v", e, limit)
	}
	var idle *quicgo.IdleTimeoutError
	if err := context.Cause(s.qc.Context()); !errors.As(err, &idle) {
		t.Fatalf("server connection ended with %v, want an idle timeout", err)
	}
}

func TestIdleTimeoutOption(t *testing.T) {
	for _, tc := range []struct {
		in, want time.Duration
		err      bool
	}{
		{0, DefaultIdleTimeout, false},
		{time.Minute, time.Minute, false},
		{MaxIdleTimeout, MaxIdleTimeout, false},
		{-time.Second, 0, true},
		{MaxIdleTimeout + time.Second, 0, true},
	} {
		tr, err := New(transport.Options{IdleTimeout: tc.in})
		if tc.err {
			if !errors.Is(err, ErrIdleTimeout) {
				t.Errorf("IdleTimeout %v: err %v, want ErrIdleTimeout", tc.in, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("IdleTimeout %v: %v", tc.in, err)
		}
		if got := tr.(*Transport).quicConfig().MaxIdleTimeout; got != tc.want {
			t.Errorf("IdleTimeout %v: MaxIdleTimeout %v, want %v", tc.in, got, tc.want)
		}
	}
}
