// Package quic is the default transport: QUIC over UDP with a throwaway
// self-signed certificate per server start, a private ALPN, no certificate
// verification by the client, one QUIC stream per channel (Multiplexed), and
// Binding() filled from the TLS exporter so a relay cannot splice two
// connections. Roaming comes from QUIC connection migration (phase 5).
// Phase 2 implements it on quic-go; this is a stub.
package quic
