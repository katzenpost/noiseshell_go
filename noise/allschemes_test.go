package noise

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"

	kemschemes "github.com/katzenpost/hpqc/kem/schemes"
	nikeschemes "github.com/katzenpost/hpqc/nike/schemes"

	"github.com/katzenpost/noiseshell_go/protocol"
)

// handshakePayloadReserve is the room MaxMessageSize must leave above a
// scheme's largest empty-payload handshake message for the application's
// handshake payloads.
const handshakePayloadReserve = 64 << 10

// shortSchemes is the representative subset run under -short.
var shortSchemes = map[string]bool{
	"x25519": true, "x448": true, "CTIDH512-X25519": true,
	"MLKEM768-X25519": true, "XWING": true, "mceliece348864-X25519": true, "mceliece8192128-X25519": true,
}

// TestAllSchemesFit fails when a registered scheme's handshake messages
// would not fit MaxMessageSize, so a new, larger scheme breaks this test
// rather than production handshakes.
func TestAllSchemesFit(t *testing.T) {
	largest, name := 0, ""
	for _, s := range kemschemes.All() {
		if n := MaxKEMHandshakeMessage(s.PublicKeySize(), s.CiphertextSize()); n > largest {
			largest, name = n, s.Name()
		}
	}
	for _, s := range nikeschemes.All() {
		if n := MaxNIKEHandshakeMessage(s.PublicKeySize()); n > largest {
			largest, name = n, s.Name()
		}
	}
	t.Logf("largest handshake message: %s, %d bytes (MaxMessageSize %d)", name, largest, MaxMessageSize)
	if largest+handshakePayloadReserve > MaxMessageSize {
		t.Fatalf("%s needs %d-byte handshake messages plus %d of payload; MaxMessageSize is %d", name, largest, handshakePayloadReserve, MaxMessageSize)
	}
}

// TestAllSchemesHandshake runs an XX handshake for every registered NIKE
// and a pqXX handshake for every registered KEM, then one transport
// message each way, and checks the largest message against the size
// formula.
func TestAllSchemesHandshake(t *testing.T) {
	var insts []protocol.Instance
	for _, s := range nikeschemes.All() {
		insts = append(insts, protocol.Instance{Kind: protocol.KindNoise, NIKE: s.Name(), Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b})
	}
	for _, s := range kemschemes.All() {
		insts = append(insts, protocol.Instance{Kind: protocol.KindPQNoise, KEM: s.Name(), Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b})
	}
	for _, inst := range insts {
		scheme := inst.NIKE + inst.KEM
		if testing.Short() && !shortSchemes[scheme] {
			continue
		}
		t.Run(inst.Kind+"/"+scheme, func(t *testing.T) {
			t.Parallel()
			want := 0
			if inst.Kind == protocol.KindNoise {
				want = MaxNIKEHandshakeMessage(nikeschemes.ByName(scheme).PublicKeySize())
			} else {
				s := kemschemes.ByName(scheme)
				want = MaxKEMHandshakeMessage(s.PublicKeySize(), s.CiphertextSize())
			}
			ini, err := Initiator(inst, staticFor(t, inst), nil, []byte("binding"))
			if err != nil {
				t.Fatal(err)
			}
			res, err := Responder(inst, staticFor(t, inst), []byte("binding"))
			if err != nil {
				t.Fatal(err)
			}
			si, sr, largest := runPairMeasured(t, ini, res)
			if largest != want {
				t.Errorf("largest handshake message %d bytes, formula says %d", largest, want)
			}
			for _, d := range []struct{ from, to *Session }{{si, sr}, {sr, si}} {
				msg := []byte("transport " + scheme)
				ct, err := d.from.Send.Encrypt(nil, nil, msg)
				if err != nil {
					t.Fatal(err)
				}
				pt, err := d.to.Recv.Decrypt(nil, nil, ct)
				if err != nil || !bytes.Equal(pt, msg) {
					t.Fatalf("transport: %q, %v", pt, err)
				}
			}
		})
	}
}

// measuringConn records the largest record written through it.
type measuringConn struct {
	net.Conn
	mu      *sync.Mutex
	largest *int
}

func (c measuringConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if n := len(b) - LengthPrefixSize; n > *c.largest {
		*c.largest = n
	}
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func runPairMeasured(t *testing.T, ini, res *Handshake) (*Session, *Session, int) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var mu sync.Mutex
	largest := 0
	type result struct {
		s   *Session
		err error
	}
	ch := make(chan result, 1)
	go func() {
		defer b.Close()
		s, _, err := Run(res, measuringConn{b, &mu, &largest}, nil)
		ch <- result{s, err}
	}()
	si, _, errI := Run(ini, measuringConn{a, &mu, &largest}, nil)
	if errI != nil {
		a.Close()
	}
	r := <-ch
	if errI != nil || r.err != nil {
		t.Fatalf("handshake: initiator %v, responder %v", errI, r.err)
	}
	return si, r.s, largest
}

// TestReadRecordRejectsOversize checks the length prefix is refused before
// the body is allocated or read.
func TestReadRecordRejectsOversize(t *testing.T) {
	hdr := []byte{0, 0x40, 0, 1} // MaxMessageSize + 1
	if _, err := ReadRecord(io.MultiReader(bytes.NewReader(hdr), eofRW{})); err == nil {
		t.Fatal("oversized record accepted")
	}
	var buf bytes.Buffer
	if err := WriteRecord(&buf, make([]byte, MaxMessageSize+1)); err == nil {
		t.Fatal("oversized record written")
	}
	big := make([]byte, 2<<20)
	if err := WriteRecord(&buf, big); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRecord(&buf)
	if err != nil || len(got) != len(big) {
		t.Fatalf("2 MiB record: %d bytes, %v", len(got), err)
	}
}
