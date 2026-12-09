package transport

// Transport names as they appear in the "transport" config field.
const (
	NameQUIC  = "quic"
	NameTCP   = "tcp"
	NameSOCKS = "socks"
	// NamePigeonhole is the Katzenpost mixnet transport (phase 4c).
	NamePigeonhole = "pigeonhole"

	// DefaultName is used when a [[host]] entry names no transport.
	DefaultName = NameQUIC
)
