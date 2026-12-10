package agent

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/keyfile"
)

// fakeTTY is a terminal whose input queue the test types into. Reads
// block until a line is queued or the read deadline passes; discard
// empties the queue as TCIFLUSH does.
type fakeTTY struct {
	mu       sync.Mutex
	cond     *sync.Cond
	in       []byte
	deadline time.Time
	prompts  []string
	// hold, if set, blocks the first open until closed: a terminal slow
	// to come up holds the prompt turn.
	hold chan struct{}
}

func newFakeTTY() *fakeTTY {
	t := &fakeTTY{}
	t.cond = sync.NewCond(&t.mu)
	return t
}

// typeLine queues a line, as the user pressing return does.
func (t *fakeTTY) typeLine(s string) {
	t.mu.Lock()
	t.in = append(t.in, s+"\n"...)
	t.mu.Unlock()
	t.cond.Broadcast()
}

func (t *fakeTTY) promptCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.prompts)
}

func (t *fakeTTY) open() (terminal, error) {
	t.mu.Lock()
	hold := t.hold
	t.hold = nil
	t.mu.Unlock()
	if hold != nil {
		<-hold
	}
	return fakeTTYConn{t}, nil
}

type fakeTTYConn struct{ t *fakeTTY }

func (c fakeTTYConn) Read(p []byte) (int, error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	for {
		if len(t.in) > 0 {
			n := copy(p, t.in)
			t.in = t.in[n:]
			return n, nil
		}
		if !t.deadline.IsZero() && !time.Now().Before(t.deadline) {
			return 0, errors.New("read deadline")
		}
		// Wake for the deadline as well as for input.
		go func(d time.Time) {
			if !d.IsZero() {
				time.Sleep(time.Until(d))
			}
			t.cond.Broadcast()
		}(t.deadline)
		t.cond.Wait()
	}
}

func (c fakeTTYConn) Write(p []byte) (int, error) {
	c.t.mu.Lock()
	if strings.Contains(string(p), "allow use of key") {
		c.t.prompts = append(c.t.prompts, string(p))
	}
	c.t.mu.Unlock()
	return len(p), nil
}

func (c fakeTTYConn) SetReadDeadline(d time.Time) error {
	c.t.mu.Lock()
	c.t.deadline = d
	c.t.mu.Unlock()
	c.t.cond.Broadcast()
	return nil
}

func (c fakeTTYConn) DiscardInput() error {
	c.t.mu.Lock()
	c.t.in = nil
	c.t.mu.Unlock()
	return nil
}

func (c fakeTTYConn) Close() error { return nil }

func confirmStore(t *testing.T, tty *fakeTTY, timeout time.Duration) (*Store, string, []byte) {
	t.Helper()
	store := NewStore(ttyConfirmer(tty.open))
	store.confirmTimeout = timeout
	k := genKey(t, keyfile.KindNIKE, "x25519")
	fp, err := store.Add(k.Kind, k.Scheme, "", k.Private, Constraints{Confirm: true})
	if err != nil {
		t.Fatal(err)
	}
	return store, fp, genKey(t, keyfile.KindNIKE, "x25519").Public
}

// TestConfirmLateAnswerNotReused is the counterexample TLC found for
// ConsentForThisRequest (models/tla_plus/agent): a prompt times out, the user
// then types "yes" to the prompt still on screen, and the line waits in
// the terminal's input queue. The next request's prompt must not take it
// as its answer.
func TestConfirmLateAnswerNotReused(t *testing.T) {
	const timeout = 100 * time.Millisecond
	tty := newFakeTTY()
	store, fp, peer := confirmStore(t, tty, timeout)

	if _, err := store.DH(fp, peer, "first:1", Binding{}); !errors.Is(err, ErrConfirm) {
		t.Fatalf("unanswered first prompt: %v, want ErrConfirm", err)
	}
	tty.typeLine("yes") // a late answer to the first prompt

	if _, err := store.DH(fp, peer, "second:1", Binding{}); !errors.Is(err, ErrConfirm) {
		t.Fatalf("second request: %v, want ErrConfirm: a yes typed before its prompt approved it", err)
	}
}

// TestConfirmAnswered: a yes typed after the prompt approves the use.
func TestConfirmAnswered(t *testing.T) {
	tty := newFakeTTY()
	store, fp, peer := confirmStore(t, tty, 10*time.Second)
	go func() {
		for tty.promptCount() == 0 {
			time.Sleep(time.Millisecond)
		}
		tty.typeLine("yes")
	}()
	if _, err := store.DH(fp, peer, "h:1", Binding{}); err != nil {
		t.Fatalf("answered prompt: %v", err)
	}
}

// TestConfirmNoStalePrompt is the counterexample TLC found for
// NoStalePrompt: requests queue for the terminal behind another prompt,
// and one whose request has ended while it waited must not be put to the
// user.
func TestConfirmNoStalePrompt(t *testing.T) {
	const timeout = 100 * time.Millisecond
	tty := newFakeTTY()
	hold := make(chan struct{})
	tty.hold = hold
	store, fp, peer := confirmStore(t, tty, timeout)

	first := make(chan error, 1)
	go func() {
		_, err := store.DH(fp, peer, "first:1", Binding{})
		first <- err
	}()
	// The first request now holds the turn, its terminal not yet open.
	time.Sleep(timeout / 4)
	var wg sync.WaitGroup
	for _, dest := range []string{"second:1", "third:1"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := store.DH(fp, peer, dest, Binding{}); !errors.Is(err, ErrConfirm) {
				t.Errorf("%s: %v, want ErrConfirm", dest, err)
			}
		}()
	}
	wg.Wait() // both have timed out waiting for the turn
	close(hold)
	<-first
	// Give an abandoned prompt the time it would need to appear.
	time.Sleep(2 * timeout)
	tty.mu.Lock()
	defer tty.mu.Unlock()
	for _, p := range tty.prompts {
		if strings.Contains(p, "second:1") || strings.Contains(p, "third:1") {
			t.Errorf("prompt shown for a request that had already ended: %q", p)
		}
	}
}
