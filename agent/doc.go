// Package agent is the protocol and key backends of noisesh-agent (PLAN
// section 5, 5.1, D4). The agent holds decrypted identity keys in memory and
// performs the static key operations of a handshake: a raw X25519 (NIKE)
// agreement or a KEM decapsulation, never a signature. It speaks CBOR over a
// unix socket in $XDG_RUNTIME_DIR/noisesh with ssh-agent's constraints
// (lifetime, confirm-per-use, lock/unlock). Every DH or Decapsulate request
// carries session binding: the protocol instance hash, the peer's static
// public key and the handshake hash so far. There is no agent forwarding,
// ever.
//
// Key backends sit behind NIKEBackend and KEMBackend; the MVP ships softkey,
// and piv, openpgp-card and pkcs11 are named post-MVP implementations
// reached through a --helper subprocess. Stub until phase 3.
package agent
