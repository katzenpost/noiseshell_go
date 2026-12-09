package agent

// Backend is what every static key backend offers: the hpqc scheme name
// and the public key bytes. A Backend is either a NIKEBackend or a
// KEMBackend; the noise package picks by the protocol instance's kind.
type Backend interface {
	Scheme() string
	Public() []byte
}

// NIKEBackend performs raw agreement with one static NIKE private key.
// The output is the scheme's DeriveSecret as is: Noise handles an all-zero
// result from a degenerate peer key itself (spec section 12.1).
type NIKEBackend interface {
	Backend
	DH(peer []byte) ([]byte, error)
}

// KEMBackend performs decapsulation with one static KEM private key.
type KEMBackend interface {
	Backend
	Decapsulate(ct []byte) ([]byte, error)
}

// Wiper is a Backend that holds private key material of its own and can
// zero it. The store wipes a backend when its identity is removed,
// replaced or expires, after the operations in flight on it have ended;
// the backend is not used again.
type Wiper interface {
	Wipe()
}
