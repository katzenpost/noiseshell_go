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

// Output pacing test parameters (PLAN 3.4, phase 5a).
const (
	// pacingRate is the throttled reader's rate: 64 KiB/s, as a slow link.
	pacingRate = 64 << 10
	// pacingChunk and pacingTick implement the rate: a chunk per tick.
	pacingTick  = 50 * time.Millisecond
	pacingChunk = pacingRate * int(pacingTick) / int(time.Second)
	// pacingFlood is how long the flood runs before the signal.
	pacingFlood = 3 * time.Second
	// pacingHeapBound is the most the heap may grow during the flood: an
	// unpaced yes would add hundreds of megabytes.
	pacingHeapBound = 48 << 20
	// pacingSignalBound is how long after the signal request the command
	// must be gone and its remaining output drained, on a loopback.
	pacingSignalBound = 5 * time.Second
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

// TestOutputPacing floods a 64 KiB/s reader with yes over tcp (inbandmux)
// and quic (nativemux). The server must block the program rather than
// buffer its output (the heap stays flat), and a signal request must still
// end it promptly, with the bounded remainder draining at once.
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
			deadline := time.Now().Add(pacingFlood)
			for time.Now().Before(deadline) {
				n, err := ch.Read(buf)
				if err != nil {
					t.Fatalf("flood ended early: %v", err)
				}
				read += n
				time.Sleep(pacingTick)
			}
			if grew := int64(heapInUse()) - int64(before); grew > pacingHeapBound {
				t.Fatalf("heap grew %d bytes during a %v flood read at %d B/s: output is buffered, not paced", grew, pacingFlood, pacingRate)
			}
			// Ctrl-C's equivalent: the signal request. The command dies,
			// the bounded remainder drains at full speed and the exit
			// request follows.
			start := time.Now()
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
			case <-time.After(pacingSignalBound):
				t.Fatalf("no exit %v after the signal; %d bytes drained", pacingSignalBound, remaining)
			}
			if d := time.Since(start); d > pacingSignalBound {
				t.Fatalf("signal took %v to end the command", d)
			}
			if !strings.Contains(logBuf.String(), "exited") {
				t.Fatalf("server never logged the exit:\n%s", logBuf.String())
			}
			t.Logf("%s: read %d bytes in %v; %d bytes drained after the signal", name, read, pacingFlood, remaining)
		})
	}
}
