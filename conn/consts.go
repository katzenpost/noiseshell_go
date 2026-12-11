package conn

import "time"

const (
	// HandshakeTimeoutMin is the least time a handshake may take before the
	// connection is abandoned; HandshakeRTTFactor scales it with the
	// transport's RTTHint so a pqXX handshake over Tor or a mixnet is not
	// cut short (PLAN section 3.1: timers derive from RTTHint). Half a
	// minute fits a Classic McEliece handshake (about 1.3 MiB per message
	// and slow key generation) on a slow machine; sshd's LoginGraceTime is
	// 120 s.
	HandshakeTimeoutMin = 30 * time.Second
	HandshakeRTTFactor  = 60

	// RefusedLinger is how long a server keeps a refused connection open
	// after sending the refused record, waiting for the client to close,
	// so the record reaches the client before the transport's close does.
	RefusedLinger = 5 * time.Second
	// lingerReadSize is the scratch buffer Refuse drains the client with.
	lingerReadSize = 1024

	// StrictHostKeyChecking values, OpenSSH's spelling.
	PolicyNameAsk       = "ask"
	PolicyNameAcceptNew = "accept-new"
	PolicyNameYes       = "yes"
	PolicyNameNo        = "no"
	// OptionStrictHostKeyChecking is the -o key.
	OptionStrictHostKeyChecking = "StrictHostKeyChecking"
)
