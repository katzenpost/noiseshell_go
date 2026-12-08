package noise

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// Fixed-input vector for DeriveStreamKey: key = 32 bytes of 0x01, stream 1.
const streamKeyVector = "56afb36214e6c119386e9ff08ec2afc615ed7ca2c7a63372d8674b9645ecff80"

func TestDeriveStreamKeyVector(t *testing.T) {
	got := hex.EncodeToString(DeriveStreamKey(bytes.Repeat([]byte{1}, KeySize), 1))
	if got != streamKeyVector {
		t.Fatalf("DeriveStreamKey vector %s", got)
	}
	if hex.EncodeToString(DeriveStreamKey(bytes.Repeat([]byte{1}, KeySize), 2)) == got {
		t.Fatal("stream id must change the key")
	}
	if hex.EncodeToString(DeriveStreamKey(bytes.Repeat([]byte{2}, KeySize), 1)) == got {
		t.Fatal("split key must change the key")
	}
}

func sessions(t *testing.T) (*Session, *Session) {
	t.Helper()
	ini, err := Initiator(xxInst, staticFor(t, xxInst), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Responder(xxInst, staticFor(t, xxInst), nil)
	if err != nil {
		t.Fatal(err)
	}
	si, sr, err := runPair(t, ini, res)
	if err != nil {
		t.Fatal(err)
	}
	return si, sr
}

func TestStreamCipher(t *testing.T) {
	si, sr := sessions(t)
	// Stream 0 is the Split keys: a fresh stream-0 state decrypts what
	// Session.Send produced.
	ct, _ := si.Send.Encrypt(nil, nil, []byte("control"))
	recv0, err := StreamCipher(sr, ControlStreamID, Recv)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := recv0.Decrypt(nil, nil, ct); err != nil || string(pt) != "control" {
		t.Fatalf("stream 0 is not the split key: %v", err)
	}
	// Streams 1 and 2, both directions, independent nonces.
	for _, id := range []uint64{1, 2, 1 << 40} {
		is, _ := StreamCipher(si, id, Send)
		ir, _ := StreamCipher(si, id, Recv)
		rs, _ := StreamCipher(sr, id, Send)
		rr, _ := StreamCipher(sr, id, Recv)
		msg := []byte(strings.Repeat("s", int(id%50)+1))
		ct, _ := is.Encrypt(nil, nil, msg)
		if pt, err := rr.Decrypt(nil, nil, ct); err != nil || !bytes.Equal(pt, msg) {
			t.Fatalf("stream %d i->r: %v", id, err)
		}
		ct, _ = rs.Encrypt(nil, nil, msg)
		if pt, err := ir.Decrypt(nil, nil, ct); err != nil || !bytes.Equal(pt, msg) {
			t.Fatalf("stream %d r->i: %v", id, err)
		}
		// A different stream's state must not open it.
		other, _ := StreamCipher(sr, id+1, Recv)
		ct, _ = is.Encrypt(nil, nil, msg)
		if _, err := other.Decrypt(nil, nil, ct); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("stream %d opened by stream %d: %v", id, id+1, err)
		}
		// Nor stream 0.
		if _, err := sr.Recv.Decrypt(nil, nil, ct); !errors.Is(err, ErrDecrypt) {
			t.Fatal("stream key opened by split key")
		}
	}
	// After Reset no stream can be derived.
	si.Reset()
	if _, err := StreamCipher(si, 1, Send); !errors.Is(err, ErrSession) {
		t.Fatalf("want ErrSession, got %v", err)
	}
}
