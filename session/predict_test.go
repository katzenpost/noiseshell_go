package session

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/predict"
	"github.com/katzenpost/noiseshell_go/term"
)

// delayConn delivers every write d later, in order: a long, fat link.
type delayConn struct {
	net.Conn
	q      chan delayed
	closed chan struct{}
	once   sync.Once
}

type delayed struct {
	at time.Time
	p  []byte
}

// delayQueue bounds the writes in flight on a delayConn.
const delayQueue = 1024

func newDelayConn(c net.Conn, d time.Duration) *delayConn {
	dc := &delayConn{Conn: c, q: make(chan delayed, delayQueue), closed: make(chan struct{})}
	go func() {
		for {
			var w delayed
			select {
			case w = <-dc.q:
			case <-dc.closed:
				return
			}
			time.Sleep(time.Until(w.at.Add(d)))
			if _, err := c.Write(w.p); err != nil {
				return
			}
		}
	}()
	return dc
}

func (c *delayConn) Write(p []byte) (int, error) {
	select {
	case c.q <- delayed{time.Now(), append([]byte(nil), p...)}:
		return len(p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *delayConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// screenWriter is the user's terminal: a screen model fed what the client
// writes to stdout, and the raw bytes.
type screenWriter struct {
	mu  sync.Mutex
	s   *term.Screen
	raw bytes.Buffer
}

func (w *screenWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.raw.Write(p)
	return w.s.Write(p)
}

func (w *screenWriter) cell(row, col int) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.s.Cell(row, col).Content
}

func (w *screenWriter) bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.raw.Bytes()...)
}

// waitFor polls cond until it holds or the bound passes; it returns how
// long it took.
func waitFor(t *testing.T, bound time.Duration, what string, cond func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !cond() {
		if time.Since(start) > bound {
			t.Fatalf("%s: not within %v", what, bound)
		}
		time.Sleep(2 * time.Millisecond)
	}
	return time.Since(start)
}

// oneWay is the test link's one-way delay.
const oneWay = 200 * time.Millisecond

// startCat runs cat on a pty over a delayed link with the given
// prediction mode, returning the user's terminal, the keyboard and the
// exit code channel.
func startCat(t *testing.T, mode *predict.Mode) (*screenWriter, io.WriteCloser, <-chan int) {
	m := pairWrapped(t, ServerOptions{User: "u", Shell: "/bin/sh"}, func(c net.Conn) net.Conn { return newDelayConn(c, oneWay) })
	in, keys := io.Pipe()
	screen := &screenWriter{s: term.NewScreen(40, 10)}
	ptyReq := &channel.PTY{Term: "xterm", Cols: 40, Rows: 10, Modes: map[uint8]uint32{term.OpECHO: 1, term.OpICANON: 1, term.OpONLCR: 1}}
	done := make(chan int, 1)
	go func() {
		code, err := Run(ctx(t), m, Request{Command: "cat", PTY: ptyReq, Predict: mode}, Stdio{Stdin: in, Stdout: screen}, nil)
		if err != nil {
			t.Error(err)
		}
		done <- code
	}()
	return screen, keys, done
}

// Over a link with a 400 ms round trip, the first keystroke waits for
// the server's echo (its epoch is tentative); once that confirmed the
// epoch, the next keystroke appears at once, long before its echo, and
// the screen is the server's once the echo arrives.
func TestPredictedEchoOverSlowLink(t *testing.T) {
	mode := predict.Always
	screen, keys, done := startCat(t, &mode)
	time.Sleep(2 * oneWay) // cat is running
	keys.Write([]byte("a"))
	took := waitFor(t, 10*oneWay, "the echo of a", func() bool { return screen.cell(0, 0) == "a" })
	if took < 2*oneWay {
		t.Fatalf("a appeared after %v, before a round trip: predicted in a tentative epoch", took)
	}
	time.Sleep(oneWay) // the echo_ack follows the echo by 50 ms
	keys.Write([]byte("b"))
	took = waitFor(t, 10*oneWay, "b", func() bool { return screen.cell(0, 1) == "b" })
	if took >= oneWay {
		t.Fatalf("b appeared after %v: not predicted", took)
	}
	// The echo confirms it; the terminal ends as the server left it.
	time.Sleep(4 * oneWay)
	if screen.cell(0, 0) != "a" || screen.cell(0, 1) != "b" {
		t.Fatalf("after the echo: %q %q", screen.cell(0, 0), screen.cell(0, 1))
	}
	if r, c := screen.s.Cursor(); r != 0 || c != 2 {
		t.Fatalf("cursor %d,%d", r, c)
	}
	keys.Write([]byte("\n\x04"))
	if code := <-done; code != 0 {
		t.Fatalf("exit %d", code)
	}
}

// --predict=never is pass-through: the user's terminal gets exactly the
// bytes the server sent.
func TestPredictNeverIsByteIdentical(t *testing.T) {
	never := predict.Never
	var outputs [][]byte
	for _, mode := range []*predict.Mode{nil, &never} {
		screen, keys, done := startCat(t, mode)
		time.Sleep(2 * oneWay)
		keys.Write([]byte("abc\n"))
		waitFor(t, 20*oneWay, "the line", func() bool { return bytes.Count(screen.bytes(), []byte("abc")) == 2 })
		if got, want := screen.bytes(), []byte("abc\r\nabc\r\n"); !bytes.Equal(got, want) {
			t.Fatalf("mode %v: %q, want %q", mode, got, want)
		}
		keys.Write([]byte("\x04"))
		if code := <-done; code != 0 {
			t.Fatalf("exit %d", code)
		}
		outputs = append(outputs, screen.bytes())
	}
	if !bytes.Equal(outputs[0], outputs[1]) {
		t.Fatalf("never %q, no prediction %q", outputs[1], outputs[0])
	}
}
