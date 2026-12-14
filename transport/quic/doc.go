// Package quic is the default transport: QUIC over UDP on quic-go with a
// throwaway self-signed certificate per server start, a private ALPN, no
// certificate verification by the client, one QUIC stream per channel
// (transport.Multiplexed), and Binding() filled from the TLS exporter so a
// relay cannot splice two connections (PLAN section 3.1).
//
// The TLS layer authenticates nothing. QUIC needs TLS 1.3 to exist, so the
// server mints an ed25519 certificate at start and the client sets
// InsecureSkipVerify: the Noise handshake that follows, run on the control
// stream, authenticates both peers by their static keys, and the exporter
// value in the Noise prologue ties that handshake to this QUIC connection.
// Verifying the throwaway certificate would add a second, weaker identity
// with nothing to pin it to.
//
// Conn: the transport.Conn's Read, Write and SetDeadline act on the control
// stream (ControlStreamID), which the client opens and the server accepts
// lazily on first use; OpenStream and AcceptStream deal in the other
// streams. Stream.ID is the QUIC stream id, which both peers see alike, so
// noise.StreamCipher keys each stream by it.
//
// Each Dial and Listen creates an explicit quic.Transport over its own UDP
// socket (never quic.DialAddr), so phase 5 can add paths for roaming.
//
// A connection ends only after Options.IdleTimeout (DefaultIdleTimeout, a
// year) without a packet from the peer, and keepalives fill the silence
// of an idle shell, so a session waits through a client's suspend or
// outage, as mosh's does, for the client to come back through Migrate.
//
// quic-go asks the kernel for large UDP socket buffers and, when it gets
// less (Linux's default net.core.rmem_max, for one), prints advice through
// the standard log package, which for noisesh is the remote command's
// stderr. New sets QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING=true unless the
// environment already decides, so the line never mixes with remote output;
// the tuning advice itself is at
// https://github.com/quic-go/quic-go/wiki/UDP-Buffer-Sizes.
package quic
