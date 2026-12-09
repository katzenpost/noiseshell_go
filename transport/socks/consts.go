package socks

import "time"

const (
	// ProxyScheme is the only accepted proxy URL scheme.
	ProxyScheme = "socks5"
	// RTTHint is the Caps.RTTHint reported for Tor circuits; it widens
	// the coalescer flush timers (PLAN section 3.3a).
	RTTHint = time.Second
	// networkTCP is the net package network the proxy is reached over.
	networkTCP = "tcp"
)
