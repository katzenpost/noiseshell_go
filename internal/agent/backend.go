package agent

// NIKEBackend performs raw agreement with one static NIKE private key.
type NIKEBackend interface {
	Scheme() string
	Public() []byte
	DH(peer []byte) ([]byte, error)
}

// KEMBackend performs decapsulation with one static KEM private key.
type KEMBackend interface {
	Scheme() string
	Public() []byte
	Decapsulate(ct []byte) ([]byte, error)
}
