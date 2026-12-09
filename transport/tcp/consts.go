package tcp

import "time"

const (
	// SchemeTCP and SchemeUnix prefix listen (and dial) addresses:
	// "tcp:host:port" and "unix:/path". A dial address without a prefix is
	// "host:port".
	SchemeTCP  = "tcp:"
	SchemeUnix = "unix:"
	// NetworkTCP and NetworkUnix are the net package network names.
	NetworkTCP  = "tcp"
	NetworkUnix = "unix"
	// RTTHint is the Caps.RTTHint reported for direct TCP paths.
	RTTHint = 10 * time.Millisecond
)
