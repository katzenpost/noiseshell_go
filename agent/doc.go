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
// reached through a --helper subprocess. Combine (hpqc's split-PRF over
// several KEM legs) and NIKEAsKEM (hpqc's hashed-ElGamal adapter) exist so a
// hybrid key's legs can later live in different holders, though the MVP
// keeps every leg in software.
//
// Locking (Store.Lock) has ssh-agent's semantics: it hides the identities
// and refuses every operation but unlock, but the decrypted keys stay in
// memory while locked; only remove, remove-all, expiry and agent exit
// zero them. The lock passphrase is kept only as an Argon2id output (the
// key file KDF and its default parameters) under a random salt, compared
// in constant time, and failed unlocks are answered after a growing delay
// as ssh-agent's are.
//
// Store holds the identities; Server serves them over the unix socket and
// never writes private material onto it; Client dials the socket, offers
// the CLI operations, and provides a noise static key (Client.StaticKey)
// whose DH or Decapsulate is a bound request to the agent.
package agent
