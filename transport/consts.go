package transport

// Transport names as they appear in the "transport" config field.
const (
	NameQUIC  = "quic"
	NameTCP   = "tcp"
	NameSOCKS = "socks"
	// NamePigeonhole is the Katzenpost mixnet transport (phase 4c):
	// experimental, built only with the build tag TagPigeonhole.
	NamePigeonhole = "pigeonhole"
	// TagPigeonhole is the build tag that includes it.
	TagPigeonhole = "pigeonhole"

	// DefaultName is used when a [[host]] entry names no transport.
	DefaultName = NameQUIC
)
