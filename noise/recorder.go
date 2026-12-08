package noise

import (
	gocipher "crypto/cipher"
	"errors"

	"github.com/katzenpost/hpqc/util"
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
