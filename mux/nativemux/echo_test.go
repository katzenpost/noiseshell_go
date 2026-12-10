package nativemux

import (
	"errors"
	"testing"

	"github.com/katzenpost/noiseshell_go/chanfsm"
	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/mux/muxtest"
)

// TestEchoAckCarriesQueuedOffset: the sender's echo_ack names the data
// bytes queued on the channel before it, stderr not counted, and the
// peer accepts it there.
func TestEchoAckCarriesQueuedOffset(t *testing.T) {
	ma, mb := pair(t)
	a, b := muxtest.OpenPair(t, ma, mb, "session")
	a.Write([]byte("abc"))
	a.Stderr().Write([]byte("e"))
	if err := a.EchoAck(4); err != nil {
		t.Fatal(err)
	}
	ch := a.(*channel)
	ch.mu.Lock()
	queued := ch.queued
	ch.mu.Unlock()
	if queued != 3 {
		t.Fatalf("queued %d, want 3", queued)
	}
	buf := make([]byte, 8)
	var got []byte
	for {
		n, ack, err := b.ReadEchoAck(buf)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, buf[:n]...)
		if ack != 0 {
			if ack != 4 || string(got) != "abc" {
				t.Fatalf("ack %d after %q", ack, got)
			}
			return
		}
	}
}

// TestEchoAckWrongOffsetIsViolation: an echo_ack whose output offset is
// not the data received before it fails the connection (spec 5.1).
func TestEchoAckWrongOffsetIsViolation(t *testing.T) {
	ma, mb := pair(t)
	a, b := muxtest.OpenPair(t, ma, mb, "session")
	ch := a.(*channel)
	a.Write([]byte("a"))
	ch.mu.Lock()
	ch.enqueue(outItem{kind: chanfsm.SendFrame, f: &frame.EchoAck{Ch: ch.id, InputSeq: 1, Out: 2}})
	ch.mu.Unlock()
	buf := make([]byte, 8)
	for {
		_, _, err := b.ReadEchoAck(buf)
		if err != nil {
			if !errors.Is(err, mux.ErrProtocol) {
				t.Fatalf("read: %v, want a protocol violation", err)
			}
			return
		}
	}
}
