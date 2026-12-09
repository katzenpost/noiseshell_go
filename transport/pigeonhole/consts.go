package pigeonhole

import "time"

const (
	// Name is the transport's name in config.
	Name = "pigeonhole"
	// AddrScheme prefixes an address: "pigeonhole:" + base64url (unpadded)
	// of the encoded rendezvous descriptor.
	AddrScheme = "pigeonhole:"

	// RTTHint is Caps.RTTHint: one box write or read across the mixnet
	// (research/05: about 25 s each). Timers that scale from it stretch
	// to minutes.
	RTTHint = 30 * time.Second
	// DefaultPollInterval is how often a reader asks for a box that is
	// not there yet; the mixnet's own latency dominates.
	DefaultPollInterval = 5 * time.Second
	// RetryInterval is how long a failed box write or read waits before
	// the next attempt.
	RetryInterval = 2 * time.Second
	// DialTimeout bounds connecting to kpclientd and its handshake.
	DialTimeout = time.Minute
	// LocalRequestTimeout bounds a daemon request that needs no mixnet
	// traffic (deriving a capability).
	LocalRequestTimeout = 30 * time.Second
	// lengthPrefixSize is the u16be length inside a box.
	lengthPrefixSize = 2
	// maxBoxData is the most data the u16be box length can describe.
	maxBoxData = 1<<16 - 1

	// DefaultListenerName is the state entry a listener with an empty
	// listen string uses.
	DefaultListenerName = "default"
	// ConnectVersion is the connect box format version.
	ConnectVersion = 1
	// MaxConnectRetries bounds the rendezvous indices a dialer tries when
	// other dialers wrote first.
	MaxConnectRetries = 64

	// State store keys.
	keyListenerPrefix = "listener:"
	keyConnPrefix     = "conn:"
	keyDialerPrefix   = "dialer:"
	// StateFileMode and StateDirMode are the file-backed store's modes:
	// the files hold capabilities.
	StateFileMode = 0o600
	StateDirMode  = 0o700
	// stateSuffix names a state file; tempSuffix the file written beside
	// it before the rename.
	stateSuffix = ".cbor"
	tempSuffix  = ".tmp"
	// connIDSize is the random id of a connection's state entry, in bytes.
	connIDSize = 16
)
