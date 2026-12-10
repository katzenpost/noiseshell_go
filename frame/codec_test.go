package frame

import (
	"bytes"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
)

func allFrames() []Frame {
	params := Params{0xa1, 0x00, 0x01} // {0: 1}
	return []Frame{
		&Open{Ch: 1, Type: "session", Window: 2 << 20, Params: params},
		&OpenOK{Ch: 1, PeerCh: 7, Window: 2 << 20},
		&OpenErr{Ch: 1, Code: 2, Msg: "no"},
		&Data{Ch: 1, Bytes: []byte("hello")},
		&Stderr{Ch: 1, Bytes: []byte("warn")},
		&Credit{Ch: 1, N: 32768},
		&EOF{Ch: 1},
		&EOR{Ch: 1},
		&Close{Ch: 1},
		&Request{Ch: 1, ID: 9, Kind_: "exec", Params: params},
		&Reply{Ch: 1, ID: 9, OK: true},
		&Global{ID: 3, Kind_: "keepalive"},
		&GlobalReply{ID: 3, OK: false, Params: params},
		&Rekey{},
		&Ping{},
		&Pong{},
		&EchoAck{Ch: 1, InputSeq: 1 << 40, Out: 1 << 33},
		&Refused{},
	}
}

func TestRoundTrip(t *testing.T) {
	seen := map[Kind]bool{}
	for _, f := range allFrames() {
		b, err := Marshal(f)
		if err != nil {
			t.Fatalf("%T: Marshal: %v", f, err)
		}
		b2, _ := Marshal(f)
		if !bytes.Equal(b, b2) {
			t.Fatalf("%T: encoding is not deterministic", f)
		}
		got, err := Unmarshal(b)
		if err != nil {
			t.Fatalf("%T: Unmarshal: %v", f, err)
		}
		if !reflect.DeepEqual(got, f) {
			t.Fatalf("%T: got %#v want %#v", f, got, f)
		}
		if seen[f.Kind()] {
			t.Fatalf("duplicate kind %d", f.Kind())
		}
		seen[f.Kind()] = true
	}
	if len(seen) != int(KindRefused) {
		t.Fatalf("test covers %d kinds, want %d", len(seen), KindRefused)
	}
}

func TestPingVector(t *testing.T) {
	// {0: 15, 1: {}}: an envelope of kind ping with an empty body map.
	want := "a2000f01a0"
	b, err := Marshal(&Ping{})
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(b) != want {
		t.Fatalf("ping vector %x want %s", b, want)
	}
}

func TestRefusedVectorAndBatch(t *testing.T) {
	// {0: 18, 1: {}}: an envelope of kind refused with an empty body map.
	want := "a2001201a0"
	b, err := Marshal(&Refused{})
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(b) != want {
		t.Fatalf("refused vector %x want %s", b, want)
	}
	// A batch of one is the array header 0x81 and the frame.
	batch := EncodeBatch([][]byte{b})
	if hex.EncodeToString(batch) != "81"+want {
		t.Fatalf("batch %x", batch)
	}
	frames, err := DecodeBatch(batch)
	if err != nil || len(frames) != 1 {
		t.Fatalf("%v %v", frames, err)
	}
	if _, ok := frames[0].(*Refused); !ok {
		t.Fatalf("%T", frames[0])
	}
	// Header sizes for one-byte and two-byte counts.
	ping, _ := Marshal(&Ping{})
	many := make([][]byte, 300)
	for i := range many {
		many[i] = ping
	}
	if got := EncodeBatch(many); len(got) != BatchHeaderMax+300*len(ping) || got[0] != 0x99 {
		t.Fatalf("300-frame batch header %x len %d", got[:3], len(got))
	}
	if _, err := DecodeBatch([]byte{0x81, 0x01}); err == nil {
		t.Fatal("malformed batch accepted")
	}
}

func TestRejects(t *testing.T) {
	cases := []struct {
		name string
		hex  string
		want error
	}{
		{"indefinite-length envelope", "bf000f01a0ff", nil},
		{"duplicate key", "a3000f000f01a0", nil},
		{"unknown kind", "a200187b01a0", ErrUnknownKind},
		{"unknown field in body", "a2000f01a10900", nil},
		{"tagged kind", "a200c10f01a0", nil},
		{"body not a map", "a2000f0100", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, err := hex.DecodeString(c.hex)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Unmarshal(b)
			if err == nil {
				t.Fatal("want error")
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("got %v want %v", err, c.want)
			}
		})
	}
}

func TestSizeLimits(t *testing.T) {
	if _, err := Unmarshal(make([]byte, MaxFrameSize+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize: %v", err)
	}
	big := &Data{Ch: 1, Bytes: make([]byte, MaxPayload+1)}
	if _, err := Marshal(big); !errors.Is(err, ErrPayload) {
		t.Fatalf("oversize payload: %v", err)
	}
	full := &Data{Ch: 1, Bytes: make([]byte, MaxPayload)}
	b, err := Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > MaxFrameSize {
		t.Fatalf("full data frame is %d bytes, over MaxFrameSize %d", len(b), MaxFrameSize)
	}
	if _, err := Unmarshal(b); err != nil {
		t.Fatal(err)
	}
}

func TestEchoAckVector(t *testing.T) {
	// {0: 17, 1: {0: 9, 1: 5, 2: 2}}: echo_ack on channel 9 for input up
	// to 5, following the first 2 data bytes.
	want := "a2001101a3000901050202"
	b, err := Marshal(&EchoAck{Ch: 9, InputSeq: 5, Out: 2})
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(b) != want {
		t.Fatalf("echo_ack vector %x want %s", b, want)
	}
}
