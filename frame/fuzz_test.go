package frame

import (
	"bytes"
	"testing"
)

// The peer controls every record's plaintext: decoding must never panic,
// and whatever decodes must re-encode to something that decodes the same.
func FuzzUnmarshal(f *testing.F) {
	for _, fr := range []Frame{&Ping{}, &Pong{}, &Rekey{}} {
		b, err := Marshal(fr)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, err := Unmarshal(b)
		if err != nil {
			return
		}
		again, err := Marshal(fr)
		if err != nil {
			t.Fatalf("decoded %T does not re-encode: %v", fr, err)
		}
		fr2, err := Unmarshal(again)
		if err != nil {
			t.Fatalf("re-encoded %T does not decode: %v", fr, err)
		}
		again2, _ := Marshal(fr2)
		if !bytes.Equal(again, again2) {
			t.Fatalf("%T is not stable across a round trip", fr)
		}
	})
}

func FuzzDecodeBatch(f *testing.F) {
	ping, _ := Marshal(&Ping{})
	f.Add(EncodeBatch([][]byte{ping, ping}))
	f.Fuzz(func(t *testing.T, b []byte) {
		DecodeBatch(b)
	})
}
