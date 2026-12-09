package noise

import (
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/katzenpost/noiseshell_go/protocol"
)

// A session exported by one side and imported elsewhere talks to the
// original peer on every stream; export after use is refused.
func TestMaterialExportImport(t *testing.T) {
	for _, inst := range []protocol.Instance{xxInst, pqInst} {
		ini, _ := Initiator(inst, staticFor(t, inst), nil, []byte("b"))
		res, _ := Responder(inst, staticFor(t, inst), []byte("b"))
		si, sr, err := runPair(t, ini, res)
		if err != nil {
			t.Fatal(err)
		}
		m, err := sr.Export()
		if err != nil {
			t.Fatal(err)
		}
		b, err := cbor.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		var m2 Material
		if err := cbor.Unmarshal(b, &m2); err != nil {
			t.Fatal(err)
		}
		sr2, err := Import(&m2)
		if err != nil {
			t.Fatal(err)
		}
		m.Zero()
		m2.Zero()
		if string(sr2.PeerStatic) != string(sr.PeerStatic) || string(sr2.HandshakeHash) != string(si.HandshakeHash) || sr2.Initiator {
			t.Fatal("imported session differs")
		}
		// Control stream and a derived stream, both directions.
		for _, id := range []uint64{ControlStreamID, 4} {
			cs, _ := StreamCipher(si, id, Send)
			ct, _ := cs.Encrypt(nil, nil, []byte("to server"))
			rs, _ := StreamCipher(sr2, id, Recv)
			if pt, err := rs.Decrypt(nil, nil, ct); err != nil || string(pt) != "to server" {
				t.Fatalf("stream %d: %q %v", id, pt, err)
			}
			ss, _ := StreamCipher(sr2, id, Send)
			ct, _ = ss.Encrypt(nil, nil, []byte("to client"))
			rc, _ := StreamCipher(si, id, Recv)
			if pt, err := rc.Decrypt(nil, nil, ct); err != nil || string(pt) != "to client" {
				t.Fatalf("stream %d back: %q %v", id, pt, err)
			}
		}
		// Once the control stream carried a record the nonces are gone.
		if _, err := sr2.Send.Encrypt(nil, nil, []byte("x")); err != nil {
			t.Fatal(err)
		}
		if _, err := sr2.Export(); !errors.Is(err, ErrMaterialUsed) {
			t.Fatalf("export after use: %v", err)
		}
		sr2.Reset()
		if _, err := sr2.Export(); !errors.Is(err, ErrSession) {
			t.Fatalf("export after reset: %v", err)
		}
		if _, err := Import(&Material{Instance: inst, K1: make([]byte, 5)}); !errors.Is(err, ErrKeySize) {
			t.Fatalf("short key: %v", err)
		}
	}
}
