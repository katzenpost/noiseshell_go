package socks

import "time"

const (
	// ProxyScheme is the only accepted proxy URL scheme.
	ProxyScheme = "socks5"
	// RTTHint is the Caps.RTTHint reported for Tor circuits. It widens the
	// coalescer flush timers (PLAN section 3.3a asks for "tens of
	// milliseconds" on Tor: mux.SendInterval gives RTTHint/2 = 50 ms) and
	// the handshake deadline. A measured Tor RTT is a few hundred ms; a
	// larger hint would space every record half that apart, which a chatty
	// protocol such as rsync's pays on every exchange.
	RTTHint = 100 * time.Millisecond
	// networkTCP is the net package network the proxy is reached over.
	networkTCP = "tcp"
)
