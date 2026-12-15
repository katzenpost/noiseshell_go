package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/internal/udprelay"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/predict"
	"github.com/katzenpost/noiseshell_go/term"
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/quic"
)

// A session over QUIC survives the client moving to new loopback sockets
// twice in the middle of a transfer: cat returns every byte and the exit
// status arrives (phase 5c).
func TestSessionSurvivesMigration(t *testing.T) {
	m, c := pairOverConn(t, transport.NameQUIC, ServerOptions{User: "u", Shell: "/bin/sh"})
	qc := c.(*quic.Conn)
	const total, chunk = 4 << 20, 32 << 10
	src := make([]byte, total)
	rand.Read(src)
	in, keys := io.Pipe()
	var out bytes.Buffer
	done := make(chan int, 1)
	go func() {
		code, err := Run(ctx(t), m, Request{Command: "cat; exit 7"}, Stdio{Stdin: in, Stdout: &out}, nil)
		if err != nil {
			t.Error(err)
		}
		done <- code
	}()
	addrs := map[string]bool{qc.LocalAddr(): true}
	for off := 0; off < total; off += chunk {
		if _, err := keys.Write(src[off : off+chunk]); err != nil {
			t.Fatal(err)
		}
		if off == total/4 || off == total/2 {
			if err := qc.Migrate(ctx(t), "127.0.0.1:0"); err != nil {
				t.Fatalf("migrate at %d: %v", off, err)
			}
			addrs[qc.LocalAddr()] = true
		}
	}
	keys.Close()
	if code := <-done; code != 7 {
		t.Fatalf("exit %d", code)
	}
	if !bytes.Equal(out.Bytes(), src) {
		t.Fatalf("got %d of %d bytes intact", out.Len(), total)
	}
	if len(addrs) != 3 {
		t.Fatalf("local addresses %v", addrs)
	}
}

// relayedQUIC connects a quic client and a server built with serverOpts
// through a relay that can drop every packet.
func relayedQUIC(t *testing.T, serverOpts transport.Options) (*quic.Conn, transport.Conn, *udprelay.Relay) {
	t.Helper()
	str, err := quic.New(serverOpts)
	if err != nil {
		t.Fatal(err)
	}
	ctr, err := quic.New(transport.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := ctx(t)
	l, err := str.Listen(c, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	r := udprelay.New(t, l.Addr())
	accepted := make(chan transport.Conn, 1)
	go func() {
		s, err := l.Accept(c)
		if err != nil {
			t.Error(err)
		}
		accepted <- s
	}()
	cc, err := ctr.Dial(c, r.Addr())
	if err != nil {
		t.Fatal(err)
	}
	sc := <-accepted
	if sc == nil {
		t.FailNow()
	}
	t.Cleanup(func() { cc.Close(); sc.Close() })
	return cc.(*quic.Conn), sc, r
}

// outageHop and outage scale the client's 10 s port hop and an outage of
// hours down to test time: the outage spans many hops, so the heartbeat
// retries roaming many times over, and is far past the time quic-go
// spends on retransmissions before backing off.
const (
	outageHop = 200 * time.Millisecond
	outage    = 4 * time.Second
)

// startRoamingCat runs cat on a pty over c with the heartbeat roaming
// every outageHop of silence; it returns the user's terminal, the
// keyboard, the number of roams tried and the exit code and error.
func startRoamingCat(t *testing.T, m mux.Mux, c *quic.Conn) (*screenWriter, io.WriteCloser, *atomic.Int32, <-chan error) {
	t.Helper()
	in, keys := io.Pipe()
	screen := &screenWriter{s: term.NewScreen(40, 10)}
	ptyReq := &channel.PTY{Term: "xterm", Cols: 40, Rows: 10, Modes: map[uint8]uint32{term.OpECHO: 1, term.OpICANON: 1, term.OpONLCR: 1}}
	mode := predict.Never
	roams := new(atomic.Int32)
	roam := func(ctx context.Context) error {
		roams.Add(1)
		return c.Migrate(ctx, "127.0.0.1:0")
	}
	rctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() {
		_, err := Run(rctx, m, Request{Command: "cat", PTY: ptyReq, Predict: &mode, Roam: roam, portHop: outageHop}, Stdio{Stdin: in, Stdout: screen}, nil)
		done <- err
	}()
	return screen, keys, roams, done
}

// TestSessionSurvivesOutage: an interactive session over QUIC whose every
// packet is dropped for many port hops is still there when the network
// comes back: the heartbeat has kept roaming, a line typed during the
// outage reaches cat, cat's output comes back, and the session exits
// normally. Under the old 2-minute idle timeout an outage that long
// (scaled) ended the connection, and the first failed roam did too.
func TestSessionSurvivesOutage(t *testing.T) {
	c, s, r := relayedQUIC(t, transport.Options{})
	m := muxPair(t, c, s, ServerOptions{User: "u", Shell: "/bin/sh"})
	screen, keys, roams, done := startRoamingCat(t, m, c)
	keys.Write([]byte("before\n"))
	waitFor(t, 10*time.Second, "cat's output before the outage", func() bool { return bytes.Count(screen.bytes(), []byte("before")) == 2 })

	r.Down(true)
	keys.Write([]byte("during\n"))
	time.Sleep(outage)
	if n := roams.Load(); n < int32(outage/outageHop/2) {
		t.Fatalf("the heartbeat roamed %d times in an outage of %v", n, outage)
	}
	r.Down(false)

	waitFor(t, 30*time.Second, "cat's output after the outage", func() bool { return bytes.Count(screen.bytes(), []byte("during")) == 2 })
	keys.Write([]byte("\x04"))
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("session ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("session did not exit after ^D")
	}
}

// TestSessionIdleLimitEnds: with a server idle timeout shorter than the
// outage, the server closes the connection, and the session ends instead
// of resuming once the network is back.
func TestSessionIdleLimitEnds(t *testing.T) {
	c, s, r := relayedQUIC(t, transport.Options{IdleTimeout: time.Second})
	m := muxPair(t, c, s, ServerOptions{User: "u", Shell: "/bin/sh"})
	screen, keys, _, done := startRoamingCat(t, m, c)
	keys.Write([]byte("before\n"))
	waitFor(t, 10*time.Second, "cat's output before the outage", func() bool { return bytes.Count(screen.bytes(), []byte("before")) == 2 })

	r.Down(true)
	time.Sleep(3 * time.Second)
	r.Down(false)
	keys.Write([]byte("after\n"))
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("session ended without an error")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("session outlived the server's idle timeout")
	}
	if bytes.Contains(screen.bytes(), []byte("after\r\nafter")) {
		t.Fatal("cat answered after the server's idle timeout")
	}
}
