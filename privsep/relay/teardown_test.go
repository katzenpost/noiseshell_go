package relay

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
)

// readEnds reports whether s.Read returns within a second.
func readEnds(s *stream) bool {
	done := make(chan struct{})
	go func() {
		s.Read(make([]byte, 1))
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(time.Second):
		return false
	}
}

// TestNoStreamOutlivesFail is the counterexample TLC found for
// FailedReachesAll (models/tla_plus/relay): a stream registered after
// fail has failed the streams it knew of is never failed, so a splice
// reading it blocks for ever and bridgeFramed never returns. A dead
// connection must refuse registration (or hand out a failed stream).
func TestNoStreamOutlivesFail(t *testing.T) {
	a, b := socketpair(t)
	defer b.Close()
	c := newFramed(a, transport.Caps{})
	c.Close()
	for name, register := range map[string]func(uint64) (*stream, error){
		"registerStream": c.registerStream,
		"openWithID":     c.openWithID,
	} {
		s, err := register(7)
		if err == nil && !readEnds(s) {
			t.Errorf("%s after fail: a live stream nothing will ever fail", name)
		}
	}
}

// TestCancelledOpenResetsLateStream: an OpenStream cancelled after the
// transport has answered must not leave the answered stream open on both
// sides.
func TestCancelledOpenResetsLateStream(t *testing.T) {
	a, b := socketpair(t)
	session := newFramed(a, transport.Caps{})
	defer session.Close()
	tr := newFramed(b, transport.Caps{})
	defer tr.Close()

	asked := make(chan uint64, 1)
	tr.mu.Lock()
	tr.onOpenRequest = func(token uint64) { asked <- token }
	tr.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	opened := make(chan error, 1)
	go func() {
		_, err := session.OpenStream(ctx)
		opened <- err
	}()
	token := <-asked
	// The session's read loop takes the reply before the open is
	// cancelled: hold it by cancelling only once the reply is registered.
	fs, err := tr.registerStream(42)
	if err != nil {
		t.Fatal(err)
	}
	var id [openReplySize]byte
	id[openReplySize-1] = 42
	session.mu.Lock() // the reply is read under the session's lock
	if err := tr.fw.write(token, flagOpenReply, id[:]); err != nil {
		session.mu.Unlock()
		t.Fatal(err)
	}
	cancel()
	session.mu.Unlock()
	if err := <-opened; !errors.Is(err, context.Canceled) {
		// The reply won the race: the open succeeded, nothing leaked.
		t.Skipf("open returned %v before the cancel", err)
	}
	if !readEnds(fs) {
		t.Fatal("the stream answered for a cancelled open was left open: no reset reached the transport side")
	}
}
