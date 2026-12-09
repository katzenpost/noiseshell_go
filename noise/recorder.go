package noise

import (
	gocipher "crypto/cipher"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/katzenpost/hpqc/util"
	"github.com/katzenpost/nyquist"
	nycipher "github.com/katzenpost/nyquist/cipher"
)

var errNoSplitKeys = errors.New("noise: handshake finished without producing two cipher keys")

// keyRecorder is a nyquist cipher.Cipher that remembers the last two keys
// New was called with. nyquist's SymmetricState.Split keys cs1 then cs2
// through Cipher.New as its final two calls, and exposes the keys no other
// way; per-stream derivation (PLAN D1) needs them raw. The protocol name is
// unchanged because String delegates. See docs/spec/README.md, "nyquist
// delegation", for the accessor that would replace this.
type keyRecorder struct {
	nycipher.Cipher
	prev, last []byte
}

func (r *keyRecorder) New(key []byte) (gocipher.AEAD, error) {
	if r.prev != nil {
		util.ExplicitBzero(r.prev)
	}
	r.prev, r.last = r.last, append([]byte(nil), key...)
	return r.Cipher.New(key)
}

// splitKeys returns (k1, k2) and forgets them.
func (r *keyRecorder) splitKeys() ([]byte, []byte, error) {
	if r.prev == nil || r.last == nil {
		return nil, nil, errNoSplitKeys
	}
	k1, k2 := r.prev, r.last
	r.prev, r.last = nil, nil
	return k1, k2, nil
}

// errSplitKeyMismatch is an internal failure: the keys keyRecorder captured
// are not the ones nyquist split into its cipher states (a nyquist change
// in the order of Cipher.New calls would cause it). It is never the peer's
// doing, so it is not a protocol mismatch.
var errSplitKeyMismatch = errors.New("noise: internal error: captured split keys do not match nyquist's cipher states")

// verifySplitKeys checks the captured k1, k2 against nyquist's own cipher
// states cs1, cs2 (unused, nonce 0): each must produce the same tag for an
// empty plaintext under nonce 0. cs1 and cs2 are consumed; the caller
// resets them afterwards.
//
// TODO(katzenpost/nyquist#8): use HandshakeStatus.SplitKeys once tagged
// and drop keyRecorder and this check.
func verifySplitKeys(c nycipher.Cipher, cs1, cs2 *nyquist.CipherState, k1, k2 []byte) error {
	for _, p := range []struct {
		cs  *nyquist.CipherState
		key []byte
	}{{cs1, k1}, {cs2, k2}} {
		if p.cs == nil {
			return errSplitKeyMismatch
		}
		want, err := p.cs.EncryptWithAd(nil, nil, nil)
		if err != nil {
			return fmt.Errorf("%w: %v", errSplitKeyMismatch, err)
		}
		ours, err := newCipherState(c, p.key)
		if err != nil {
			return fmt.Errorf("%w: %v", errSplitKeyMismatch, err)
		}
		got, err := ours.Encrypt(nil, nil, nil)
		ours.Reset()
		if err != nil || subtle.ConstantTimeCompare(got, want) != 1 {
			return errSplitKeyMismatch
		}
	}
	return nil
}
