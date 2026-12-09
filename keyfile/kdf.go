package keyfile

import "fmt"

// DeriveKey is the key file KDF on its own: Argon2id over passphrase and
// salt with p (zero fields take the defaults), checked against the same
// salt size and parameter caps as Decrypt. It returns KeySize bytes.
// noisesh-agent uses it for its lock passphrase.
func DeriveKey(passphrase, salt []byte, p KDFParams) ([]byte, error) {
	p = p.withDefaults()
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("%w: salt is %d bytes, want %d", ErrFormat, len(salt), SaltSize)
	}
	if err := checkKDF(p); err != nil {
		return nil, err
	}
	return deriveKey(passphrase, KDF{Name: KDFName, Salt: salt, T: p.Time, MKiB: p.MemoryKiB, P: p.Threads}), nil
}
