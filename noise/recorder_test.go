package noise

import (
	"errors"
	"testing"

	"github.com/katzenpost/nyquist"
)

// TestVerifySplitKeys drives nyquist directly so finish does not consume
// the cipher states, then checks the self-check accepts the captured keys
// and rejects swapped ones.
func TestVerifySplitKeys(t *testing.T) {
	for _, inst := range []struct {
		name string
		ini  func() (*Handshake, *Handshake)
	}{
		{"xx", func() (*Handshake, *Handshake) {
			i, _ := Initiator(xxInst, staticFor(t, xxInst), nil, nil)
			r, _ := Responder(xxInst, staticFor(t, xxInst), nil)
			return i, r
		}},
		{"pqxx", func() (*Handshake, *Handshake) {
			i, _ := Initiator(pqInst, staticFor(t, pqInst), nil, nil)
			r, _ := Responder(pqInst, staticFor(t, pqInst), nil)
			return i, r
		}},
	} {
		t.Run(inst.name, func(t *testing.T) {
			check := func(swap bool) error {
				ini, res := inst.ini()
				w, r := ini, res
				for {
					msg, werr := w.hs.WriteMessage(nil, nil)
					if werr != nil && !errors.Is(werr, nyquist.ErrDone) {
						t.Fatal(werr)
					}
					if _, rerr := r.hs.ReadMessage(nil, msg); rerr != nil && !errors.Is(rerr, nyquist.ErrDone) {
						t.Fatal(rerr)
					}
					if werr != nil {
						break
					}
					w, r = r, w
				}
				st := ini.hs.GetStatus()
				k1, k2, err := ini.rec.splitKeys()
				if err != nil {
					t.Fatal(err)
				}
				if swap {
					k1, k2 = k2, k1
				}
				return verifySplitKeys(ini.cipher, st.CipherStates[0], st.CipherStates[1], k1, k2)
			}
			if err := check(false); err != nil {
				t.Fatalf("captured keys rejected: %v", err)
			}
			if err := check(true); !errors.Is(err, errSplitKeyMismatch) {
				t.Fatalf("swapped keys: %v", err)
			}
			if errors.Is(errSplitKeyMismatch, ErrProtocolMismatch) {
				t.Fatal("an internal error must not read as a protocol mismatch")
			}
		})
	}
}
