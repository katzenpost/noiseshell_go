package noise

import (
	gocipher "crypto/cipher"
	"errors"

	"github.com/katzenpost/hpqc/util"
	nycipher "github.com/katzenpost/nyquist/cipher"
)

// Errors of the transport phase.
var (
	ErrDecrypt        = errors.New("noise: decryption failed")
	ErrNonceExhausted = errors.New("noise: nonce exhausted; rekey was due")
	ErrMessageSize    = errors.New("noise: message exceeds MaxMessageSize")
	ErrKeySize        = errors.New("noise: key is not 32 bytes")
)

// CipherState is a Noise transport CipherState: an AEAD keyed with k and a
// 64-bit nonce n that increments on every successful operation. It is not
// safe for concurrent use; each direction of each stream has its own.
type CipherState struct {
	cipher nycipher.Cipher
	aead   gocipher.AEAD
	k      []byte
	n      uint64
}

func newCipherState(c nycipher.Cipher, key []byte) (*CipherState, error) {
	cs := &CipherState{cipher: c}
	if err := cs.setKey(key); err != nil {
		return nil, err
	}
	return cs, nil
}

func (cs *CipherState) setKey(key []byte) error {
	if len(key) != KeySize {
		return ErrKeySize
	}
	aead, err := cs.cipher.New(key)
	if err != nil {
		return err
	}
	if cs.k != nil {
		util.ExplicitBzero(cs.k)
	}
	cs.k = append([]byte(nil), key...)
	cs.aead = aead
	cs.n = 0
	return nil
}

// Encrypt appends ENCRYPT(k, n, ad, plaintext) to dst and increments n.
func (cs *CipherState) Encrypt(dst, ad, plaintext []byte) ([]byte, error) {
	if cs.n > maxNonce {
		return nil, ErrNonceExhausted
	}
	if len(plaintext)+cs.aead.Overhead() > MaxMessageSize {
		return nil, ErrMessageSize
	}
	out := cs.aead.Seal(dst, cs.cipher.EncodeNonce(cs.n), plaintext, ad)
	cs.n++
	return out, nil
}

// Decrypt appends DECRYPT(k, n, ad, ciphertext) to dst and increments n. On
// failure n is unchanged.
func (cs *CipherState) Decrypt(dst, ad, ciphertext []byte) ([]byte, error) {
	if cs.n > maxNonce {
		return nil, ErrNonceExhausted
	}
	if len(ciphertext) > MaxMessageSize {
		return nil, ErrMessageSize
	}
	out, err := cs.aead.Open(dst, cs.cipher.EncodeNonce(cs.n), ciphertext, ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	cs.n++
	return out, nil
}

// Rekey replaces k with REKEY(k) = ENCRYPT(k, 2^64-1, empty, zeros[32])[:32]
// (Noise section 4.2) and resets n to 0, matching nyquist's generic rekey.
func (cs *CipherState) Rekey() error {
	var zeros [KeySize]byte
	newKey := cs.aead.Seal(nil, cs.cipher.EncodeNonce(RekeyNonce), zeros[:], nil)[:KeySize]
	defer util.ExplicitBzero(newKey)
	return cs.setKey(newKey)
}

// Nonce returns the next nonce value.
func (cs *CipherState) Nonce() uint64 { return cs.n }

// Overhead is the AEAD tag size.
func (cs *CipherState) Overhead() int { return cs.aead.Overhead() }

// Reset wipes the key; the state is unusable afterwards.
func (cs *CipherState) Reset() {
	if cs.k != nil {
		util.ExplicitBzero(cs.k)
		cs.k = nil
	}
	cs.aead = nil
}
