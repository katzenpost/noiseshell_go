package quic

import "time"

const (
	// ALPN is the private application protocol name offered in the
	// throwaway TLS handshake.
	ALPN = "noisesh/1"
	// ExporterLabel is the TLS exporter label whose output is Binding().
	ExporterLabel = "EXPORTER-noisesh-binding"
	// ExporterLength is the number of binding bytes exported.
	ExporterLength = 32
	// RTTHint is the Caps.RTTHint reported for direct QUIC paths.
	RTTHint = time.Millisecond

	// CertValidity is the lifetime of the ephemeral self-signed certificate
	// a server generates at start. The client never verifies it, so the
	// value only has to outlive the process.
	CertValidity = 365 * 24 * time.Hour
	// CertSubject is the certificate's common name; it carries no meaning.
	CertSubject = "noisesh"

	// KeepAlivePeriod keeps NAT bindings alive on idle shells.
	KeepAlivePeriod = 15 * time.Second
	// DefaultIdleTimeout is how long a connection may go without any
	// packet from the peer before it is closed, when Options.IdleTimeout
	// is zero. Keepalives keep it from firing on an idle shell; it fires
	// only when the peer has vanished (a suspended laptop, a lost
	// network), and it is a year so that, as with mosh, the shell waits
	// for the client to come back and roam onto the connection
	// (Conn.Migrate). The effective value is the smaller of the two
	// peers' (RFC 9000 section 10.1), so either side can bound it.
	DefaultIdleTimeout = 365 * 24 * time.Hour
	// MaxIdleTimeout is the largest Options.IdleTimeout accepted. quic-go
	// keeps deadlines as int64 nanoseconds of monotonic time and turns
	// the peer's max_idle_timeout (milliseconds) into a time.Duration,
	// both of which overflow at about 292 years; a year is far inside
	// that and longer than any outage worth waiting out.
	MaxIdleTimeout = DefaultIdleTimeout
	// HandshakeIdleTimeout is how long without any packet before the QUIC
	// handshake completes (the client's HANDSHAKE_DONE). quic-go's default
	// of 5 s is short when the Noise handshake's megabyte-sized messages
	// (Classic McEliece) follow at once on a loaded host or a slow link,
	// and it fails with the same "no recent network activity" error.
	HandshakeIdleTimeout = 30 * time.Second
	// MaxIncomingStreams is the number of channels a peer may have open.
	MaxIncomingStreams = 1024

	// ControlStreamID is the QUIC id of the first client-initiated
	// bidirectional stream, which is the control stream: the handshake
	// runs on it and it keeps mux.ControlStreamID = noise.ControlStreamID = 0.
	ControlStreamID = 0

	// closeCodeNormal is the application error code sent on Close.
	closeCodeNormal = 0
	// closeReason is the application close reason string.
	closeReason = "closed"
	// networkUDP is the net package network name.
	networkUDP = "udp"

	// envDisableBufferWarning is quic-go's switch for the line it prints
	// through the standard log package when the kernel refuses the UDP
	// buffer size it asks for (its documented knob; see the package doc).
	envDisableBufferWarning = "QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING"
)
