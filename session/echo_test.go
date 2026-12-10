package session

import (
	"io"
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/mux"
)

// testEchoDelay stands in for channel.EchoAckDelay in these tests.
const (
	testEchoDelay   = 20 * time.Millisecond
	testEchoTimeout = 5 * time.Second
)

// echoChannel is the channel side of an echoAcker under test: Read
// yields the queued input chunks, then EOF once done is closed; EchoAck
// records each marker with the time it was sent.
type echoChannel struct {
	mux.Channel
	in   chan []byte
	mu   sync.Mutex
	acks []sentAck
}

type sentAck struct {
	seq uint64
	at  time.Time
}

func (c *echoChannel) Read(p []byte) (int, error) {
	b, ok := <-c.in
	if !ok {
		return 0, io.EOF
	}
	return copy(p, b), nil
}

func (c *echoChannel) Write(p []byte) (int, error) { return len(p), nil }

func (c *echoChannel) EchoAck(seq uint64) error {
	c.mu.Lock()
	c.acks = append(c.acks, sentAck{seq, time.Now()})
	c.mu.Unlock()
	return nil
}

func (c *echoChannel) sent() []sentAck {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]sentAck(nil), c.acks...)
}

func startEcho(t *testing.T, dst io.Writer) (*echoChannel, func()) {
	c := &echoChannel{in: make(chan []byte, 4)}
	a := newEchoAcker(c)
	a.delay = testEchoDelay
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a.copyInput(dst) }()
	go func() { defer wg.Done(); a.run() }()
	return c, func() { close(c.in); wg.Wait() }
}

// blockingPTY blocks every write until release is closed.
type blockingPTY struct {
	release  chan struct{}
	mu       sync.Mutex
	returned time.Time
}

func (w *blockingPTY) Write(p []byte) (int, error) {
	<-w.release
	w.mu.Lock()
	w.returned = time.Now()
	w.mu.Unlock()
	return len(p), nil
}

// TestEchoAckAfterBlockingWrite: the echo clock starts when the write to
// the terminal has returned, not when the input arrived (review item 3).
func TestEchoAckAfterBlockingWrite(t *testing.T) {
	w := &blockingPTY{release: make(chan struct{})}
	c, stop := startEcho(t, w)
	c.in <- []byte("abc")
	time.Sleep(3 * testEchoDelay)
	if acks := c.sent(); len(acks) != 0 {
		t.Fatalf("ack %v while the write still blocks", acks)
	}
	close(w.release)
	deadline := time.Now().Add(testEchoTimeout)
	for len(c.sent()) == 0 && time.Now().Before(deadline) {
		time.Sleep(testEchoDelay / 4)
	}
	stop()
	acks := c.sent()
	if len(acks) != 1 || acks[0].seq != 3 {
		t.Fatalf("acks %v, want one for 3", acks)
	}
	w.mu.Lock()
	returned := w.returned
	w.mu.Unlock()
	if acks[0].at.Before(returned.Add(testEchoDelay)) {
		t.Fatalf("ack %v after the write returned at %v: under the delay", acks[0].at.Sub(returned), returned)
	}
}

// partialPTY takes at most one byte per write, with no error, and pauses
// between writes; accepted counts what it took.
type partialPTY struct {
	mu       sync.Mutex
	accepted uint64
}

func (w *partialPTY) Write(p []byte) (int, error) {
	time.Sleep(testEchoDelay)
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	w.accepted++
	return 1, nil
}

func (w *partialPTY) taken() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.accepted
}

// TestEchoAckPartialWrites: a short write acknowledges only the bytes the
// terminal took, the rest are written too, and every input byte is
// acknowledged in the end (review item 3; before, a short write was
// counted as complete and the rest of the input dropped).
func TestEchoAckPartialWrites(t *testing.T) {
	const input = "abcd"
	w := &partialPTY{}
	c, stop := startEcho(t, w)
	c.in <- []byte(input)
	var last uint64
	deadline := time.Now().Add(testEchoTimeout)
	for last < uint64(len(input)) && time.Now().Before(deadline) {
		for _, a := range c.sent() {
			if a.seq > w.taken() {
				t.Fatalf("ack %d with %d bytes at the terminal", a.seq, w.taken())
			}
			last = max(last, a.seq)
		}
		time.Sleep(testEchoDelay / 4)
	}
	stop()
	if last != uint64(len(input)) || w.taken() != uint64(len(input)) {
		t.Fatalf("last ack %d, %d bytes written, want %d", last, w.taken(), len(input))
	}
}
