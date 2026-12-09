package noise

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestHelloRoundTripAndVector(t *testing.T) {
	b, err := (&Hello{User: "d"}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// {0: "d"} in deterministic CBOR.
	if !bytes.Equal(b, []byte{0xa1, 0x00, 0x61, 0x64}) {
		t.Fatalf("encoding %x", b)
	}
	h, err := UnmarshalHello(b)
	if err != nil || h.User != "d" {
		t.Fatalf("%+v %v", h, err)
	}
	for _, bad := range [][]byte{{0xa0}, {0xa1, 0x00, 0x60}, {0xa2, 0x00, 0x61, 0x64, 0x01, 0x00}, {0xff}} {
		if _, err := UnmarshalHello(bad); !errors.Is(err, ErrHello) {
			t.Errorf("%x: %v", bad, err)
		}
	}
	if _, err := (&Hello{User: strings.Repeat("x", MaxUserLen+1)}).Marshal(); !errors.Is(err, ErrHello) {
		t.Fatal(err)
	}
	p, err := HelloPayloads(&Hello{User: "d"})
	if err != nil || len(p) != 2 || p[0] != nil || !bytes.Equal(p[1], b) {
		t.Fatalf("%v %v", p, err)
	}
}

// The hello travels in the initiator's second message (the first encrypted
// one) and comes out on the responder as its first received payload.
func TestHelloThroughHandshake(t *testing.T) {
	ini := mustIni(t)
	res, err := Responder(xxInst, staticFor(t, xxInst), nil)
	if err != nil {
		t.Fatal(err)
	}
	payloads, _ := HelloPayloads(&Hello{User: "alice"})
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	type out struct {
		got [][]byte
		err error
	}
	done := make(chan out, 1)
	go func() {
		_, got, err := Run(res, b, nil)
		done <- out{got, err}
	}()
	if _, _, err := Run(ini, a, payloads); err != nil {
		t.Fatal(err)
	}
	o := <-done
	if o.err != nil {
		t.Fatal(o.err)
	}
	if len(o.got) != 2 || len(o.got[0]) != 0 {
		t.Fatalf("responder payloads %q", o.got)
	}
	h, err := UnmarshalHello(o.got[1])
	if err != nil || h.User != "alice" {
		t.Fatalf("%+v %v", h, err)
	}
}
