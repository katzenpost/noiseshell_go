//go:build pigeonhole

package pigeonhole

import "time"

const (
	// Name is the transport's name in config.
	Name = "pigeonhole"
	// AddrScheme prefixes an address: "pigeonhole:" + a label. A
	// listener's label names its state; a client's names its link.
	AddrScheme = "pigeonhole:"
	// DefaultListenerName is the label of a listener with an empty listen
	// string.
	DefaultListenerName = "default"
	// MaxLabelLength bounds a listener, voucher or link label.
	MaxLabelLength = 64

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
	// traffic (deriving a capability, the voucher cryptography).
	LocalRequestTimeout = 30 * time.Second

	// Box layout: u32be connection number, u16be data length, data, zero
	// padding to the box size.
	seqSize       = 4
	lengthSize    = 2
	boxHeaderSize = seqSize + lengthSize
	// maxBoxData is the most data the u16be length can describe.
	maxBoxData = 1<<16 - 1

	// VoucherSize is the length of a Contact Voucher (hpqc/voucher).
	VoucherSize = 32
	// VoucherCodeGroup is how many characters of a voucher code are shown
	// together, as hushphone shows them (src/bridge.rs group_code).
	VoucherCodeGroup = 8
	// VoucherCheckDigits and voucherCheckModulus make the check digits
	// both people compare: SHAKE256 of the voucher, its first four bytes
	// big-endian, mod 10000 (hushphone src/sound.rs check).
	VoucherCheckDigits  = 4
	voucherCheckBytes   = 4
	voucherCheckModulus = 10000
	// ServerDisplayName and ClientDisplayName are the names each side
	// gives the voucher protocol, which shows them to the other: fixed, so
	// they say nothing about the operator's labels or the client's user.
	ServerDisplayName = "noiseshd"
	ClientDisplayName = "noisesh"
	// Reply framing of a compact-form voucher (hpqc/voucher doc.go,
	// pigeonhole_protocols katzenqt1 client/exec.rs): pieces of a box less
	// one byte, each behind replyContinued, the last behind replyFinal.
	replyContinued = 'C'
	replyFinal     = 'F'
	replyTagSize   = 1
	// Payload forms (hpqc/voucher PayloadVersion): the CBOR major type of
	// box 0's first byte.
	payloadFormLong     = 1
	payloadFormCompact  = 2
	cborMajorShift      = 5
	cborMajorArray      = 4
	cborMajorMap        = 5
	voucherStateVersion = 1

	// State store key prefixes and separator.
	keySep           = ":"
	keyVoucherPrefix = "voucher"
	keyLinkPrefix    = "link"
	keyRevokedPrefix = "revoked"
	// StateFileMode and StateDirMode are the file-backed store's modes:
	// the files hold capabilities.
	StateFileMode = 0o600
	StateDirMode  = 0o700
	// stateSuffix names a state file; tempSuffix the file written beside
	// it before the rename; lockSuffix a link's lock file.
	stateSuffix = ".cbor"
	tempSuffix  = ".tmp"
	lockSuffix  = ".lock"
)
