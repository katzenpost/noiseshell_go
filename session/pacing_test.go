package session

import (
	"bytes"
	"context"
	"log/slog"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/mux/inbandmux"
	"github.com/katzenpost/noiseshell_go/mux/nativemux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/quic"
	"github.com/katzenpost/noiseshell_go/transport/tcp"
)

// Output pacing test parameters (PLAN 3.4, phase 5a). The test decides
// nothing by elapsed time: the flood is a number of chunks, the reader's
// pause between chunks only keeps it slower than yes, and the signal's
// effect is measured in bytes, so a slow runner cannot fail it.
const (
	// pacingChunk is what the throttled reader takes per pause.
	pacingChunk = 3 << 10
	// pacingPause keeps the reader far slower than yes (about 64 KiB/s); it
	// shapes the load and is never asserted on.
	pacingPause = 50 * time.Millisecond
	// pacingFloodChunks is how many chunks the reader takes before the
	// signal (about three seconds of flood at that rate).
	pacingFloodChunks = 60
	// pacingHeapBound is the most the heap may grow during the flood: an
	// unpaced yes would add hundreds of megabytes.
	pacingHeapBound = 48 << 20
	// pacingRemainderBound is the most output that may still arrive after
	// the signal: the channel window plus what the transport, the pty and
	// the program hold (a few MiB). Output buffered instead of paced
	// during the flood would be far beyond it.
	pacingRemainderBound = 4*mux.InitialWindow + 4<<20
)

// transportPair connects two transport.Conns of the named transport over
// loopback.
func transportPair(t *testing.T, tr transport.Transport, listen string) (transport.Conn, transport.Conn) {
	t.Helper()
	c := ctx(t)
	l, err := tr.Listen(c, listen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	accepted := make(chan transport.Conn, 1)
	go func() {
		s, err := l.Accept(c)
		if err != nil {
			t.Error(err)
			accepted <- nil
			return
		}
		accepted <- s
	}()
	cc, err := tr.Dial(c, l.Addr())
	if err != nil {
		t.Fatal(err)
	}
	sc := <-accepted
	if sc == nil {
		t.FailNow()
	}
	return cc, sc
}

// pairOver is pair over a real transport: tcp with inbandmux or quic with
// nativemux.
func pairOver(t *testing.T, name string, opts ServerOptions) mux.Mux {
	t.Helper()
	m, _ := pairOverConn(t, name, opts)
	return m
}

// pairOverConn is pairOver that also returns the client's transport conn.
func pairOverConn(t *testing.T, name string, opts ServerOptions) (mux.Mux, transport.Conn) {
	t.Helper()
	var ca, cb transport.Conn
	switch name {
	case transport.NameTCP:
		tr, err := tcp.New(transport.Options{})
		if err != nil {
			t.Fatal(err)
		}
		ca, cb = transportPair(t, tr, "tcp:127.0.0.1:0")
	case transport.NameQUIC:
		tr, err := quic.New(transport.Options{})
		if err != nil {
			t.Fatal(err)
		}
		ca, cb = transportPair(t, tr, "127.0.0.1:0")
	default:
		t.Fatalf("no pair for %s", name)
	}
	return muxPair(t, ca, cb, opts), ca
}

// muxPair runs the handshake over a connected client (ca) and server (cb)
// transport conn and serves sessions with opts on the server's mux; it
// returns the client's mux.
func muxPair(t *testing.T, ca, cb transport.Conn, opts ServerOptions) mux.Mux {
	t.Helper()
	opts = hermeticHome(t, opts)
	ini, _ := noise.Initiator(xxInst, static(t), nil, ca.Binding())
	res, _ := noise.Responder(xxInst, static(t), cb.Binding())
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
	if sr == nil {
		t.FailNow()
	}
	var mc, ms mux.Mux
	if _, ok := ca.(transport.Multiplexed); ok {
		if mc, err = nativemux.New(ca, si); err != nil {
			t.Fatal(err)
		}
		if ms, err = nativemux.New(cb, sr); err != nil {
			t.Fatal(err)
		}
	} else {
		mc, ms = inbandmux.New(ca, si), inbandmux.New(cb, sr)
	}
	t.Cleanup(func() { mc.Close(); ms.Close() })
	c, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		for {
			in, err := ms.Accept(c)
			if err != nil {
				return
			}
			go Serve(c, in, opts)
		}
	}()
	return mc
}

// heapInUse is the live heap after a collection.
func heapInUse() uint64 {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

// TestOutputPacing floods a slow reader with yes over tcp (inbandmux)
// and quic (nativemux). The server must block the program rather than
// buffer its output (the heap stays flat), and a signal request must still
// end it with only a bounded remainder (in bytes) left to drain.
func TestOutputPacing(t *testing.T) {
	for _, name := range []string{transport.NameTCP, transport.NameQUIC} {
		t.Run(name, func(t *testing.T) {
			var logBuf bytes.Buffer
			log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			m := pairOver(t, name, ServerOptions{User: "u", Shell: "/bin/sh", Log: log})
			c := ctx(t)
			ch, err := m.Open(c, channel.TypeSession, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer ch.Close()
			p, _ := channel.EncodeRequest(&channel.Exec{Command: "exec yes"})
			if ok, _, err := ch.Request(c, channel.RequestExec, p); err != nil || !ok {
				t.Fatalf("exec: %v %v", ok, err)
			}
			before := heapInUse()
			buf := make([]byte, pacingChunk)
			var read int
			for range pacingFloodChunks {
				n, err := ch.Read(buf)
				if err != nil {
					t.Fatalf("flood ended early: %v", err)
				}
				read += n
				time.Sleep(pacingPause)
			}
			if grew := int64(heapInUse()) - int64(before); grew > pacingHeapBound {
				t.Fatalf("heap grew %d bytes while a slow reader took %d bytes: output is buffered, not paced", grew, read)
			}
			// Ctrl-C's equivalent: the signal request. The command dies,
			// the bounded remainder drains at full speed and the exit
			// request follows.
			p, _ = channel.EncodeRequest(&channel.Signal{Name: "INT"})
			go ch.Request(c, channel.RequestSignal, p) // its reply queues behind the remaining output
			exit := make(chan string, 1)
			go func() {
				for r := range ch.Requests() {
					r.Reply(true, nil)
					if r.Kind == channel.RequestExitSignal || r.Kind == channel.RequestExitStatus {
						exit <- r.Kind
					}
				}
			}()
			remaining := 0
			for {
				n, err := ch.Read(buf)
				remaining += n
				if err != nil {
					break
				}
			}
			select {
			case kind := <-exit:
				if kind != channel.RequestExitSignal {
					t.Fatalf("exit %s, want exit_signal (stderr:\n%s)", kind, logBuf.String())
				}
			case <-c.Done():
				t.Fatalf("no exit after the signal; %d bytes drained", remaining)
			}
			if remaining > pacingRemainderBound {
				t.Fatalf("%d bytes arrived after the signal, bound %d: output was buffered, not paced", remaining, pacingRemainderBound)
			}
			if !strings.Contains(logBuf.String(), "exited") {
				t.Fatalf("server never logged the exit:\n%s", logBuf.String())
			}
			t.Logf("%s: read %d bytes during the flood; %d bytes drained after the signal", name, read, remaining)
		})
	}
}
