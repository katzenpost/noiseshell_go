//go:build pigeonhole

package pigeonhole

import "time"

const (
	// Name is the transport's name in config.
	Name = "pigeonhole"
	// AddrScheme prefixes an address. A host's is "pigeonhole:" and the
	// service id; a listener's listen string is a label, and its Addr the
	// scheme and the service id.
	AddrScheme = "pigeonhole:"
	// DefaultListenerName is the label of a listener with an empty listen
	// string.
	DefaultListenerName = "default"
	// MaxLabelLength bounds a listener label, which names a directory.
	MaxLabelLength = 64

	// ServiceIDSize is the length of a service id, the BLAKE2b-256 hash
	// of the service's public key; its text form is twice as many hex
	// digits.
	ServiceIDSize = 32

	// RTTHint is Caps.RTTHint: one box write or read across the mixnet
	// (research/05: about 25 s each). Timers that scale from it stretch
	// to minutes.
	RTTHint = 30 * time.Second
	// DialTimeout bounds connecting to kpclientd and its handshake.
	DialTimeout = time.Minute
	// endTimeout bounds the end box Close sends: a write or two across
	// the mixnet.
	endTimeout = 2 * RTTHint

	// Box layout, pigeonhole_protocols' protocols/stream: a flags byte,
	// bit 0 (flagEnd) set on the sender's last box, then the data.
	flagsSize = 1

	// ServerDisplayName and ClientDisplayName are the names each side
	// gives the voucher handshake, which shows them to the other: fixed,
	// so they say nothing about the operator's labels or the client's
	// user.
	ServerDisplayName = "noiseshd"
	ClientDisplayName = "noisesh"

	// remoteIDSize is the random part of a server connection's
	// RemoteAddr, which tells one session from another in logs.
	remoteIDSize = 4
	// remotePrefix starts a server connection's RemoteAddr.
	remotePrefix = AddrScheme + "session-"

	// StateDirMode is the mode of the directories the transport creates:
	// they hold the service's private key and its sessions' capabilities.
	StateDirMode = 0o700

	// logModule names the framework's log lines.
	logModule = "pigeonhole"
)
