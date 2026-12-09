package conn

import "time"

const (
	// HandshakeTimeoutMin is the least time a handshake may take before the
	// connection is abandoned; HandshakeRTTFactor scales it with the
	// transport's RTTHint so a pqXX handshake over Tor or a mixnet is not
	// cut short (PLAN section 3.1: timers derive from RTTHint).
	HandshakeTimeoutMin = 10 * time.Second
	HandshakeRTTFactor  = 60

	// StrictHostKeyChecking values, OpenSSH's spelling.
	PolicyNameAsk       = "ask"
	PolicyNameAcceptNew = "accept-new"
	PolicyNameYes       = "yes"
	PolicyNameNo        = "no"
	// OptionStrictHostKeyChecking is the -o key.
	OptionStrictHostKeyChecking = "StrictHostKeyChecking"
)
