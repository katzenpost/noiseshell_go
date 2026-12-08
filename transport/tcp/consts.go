package tcp

import "time"

const (
	// SchemeTCP and SchemeUnix prefix listen addresses.
	SchemeTCP  = "tcp:"
	SchemeUnix = "unix:"
	// RTTHint is the Caps.RTTHint reported for direct TCP paths.
	RTTHint = 10 * time.Millisecond
)
