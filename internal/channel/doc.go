// Package channel is the noisesh equivalent of SSH channels (PLAN section
// 3.3): channel types, the typed CBOR bodies of session requests, and the
// registry that routes a peer's open to the code for its type, built on
// mux.Mux. Channel types in v1 are session, file (PLAN section 3.4),
// direct_tcp and forwarded_tcp; there is no agent channel type and never
// will be (D4). Channels are concrete types, not an interface: they are the
// protocol. Phase 1 defines the request bodies and registers session and
// file as stubs; PTY and exec execution arrive in phase 2, file mode in
// phase 4.
package channel
