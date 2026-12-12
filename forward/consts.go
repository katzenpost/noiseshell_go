package forward

import "time"

// Global request kinds (RFC 4254 section 7.1 names, our spelling).
const (
	RequestTCPIPForward       = "tcpip_forward"
	RequestCancelTCPIPForward = "cancel_tcpip_forward"
)

// Listener policy.
const (
	// LoopbackBind is where a -L, -D or -R listener binds when the spec
	// names no address (ssh's default; GatewayPorts off).
	LoopbackBind = "localhost"
	// MaxRemoteForwards bounds tcpip_forward listeners per connection.
	MaxRemoteForwards = 64
	// MaxPort is the largest TCP port.
	MaxPort = 65535
	// ConnectTimeout bounds the server's connect for a direct_tcp open and
	// the client's for a forwarded_tcp open.
	ConnectTimeout = 30 * time.Second
	// AcceptRetryMin and AcceptRetryMax bound the pause before a -R
	// listener retries a failed accept.
	AcceptRetryMin = 5 * time.Millisecond
	AcceptRetryMax = time.Second
	// specSeparator separates the fields of -L, -R and -D arguments; ssh
	// also accepts "/".
	specSeparator    = ":"
	specSeparatorAlt = "/"
	// unspecified addresses that mean "every interface" in a spec.
	bindAny   = "*"
	bindAny4  = "0.0.0.0"
	bindAny6  = "::"
	bindEmpty = ""
)

// Open error messages.
const (
	rejectNotAllowed = "port forwarding is not allowed on this server"
	rejectConnect    = "connect failed"
	rejectNoForward  = "no such remote forward"
	rejectBadParams  = "malformed forwarding parameters"
)

// SOCKS5 constants for the dynamic forwarder (RFC 1928).
const (
	socksVersion         = 0x05
	socksNoAuth          = 0x00
	socksNoAcceptable    = 0xff
	socksCmdConnect      = 0x01
	socksAddrIPv4        = 0x01
	socksAddrDomain      = 0x03
	socksAddrIPv6        = 0x04
	socksReplySuccess    = 0x00
	socksReplyFailure    = 0x01
	socksReplyNotAllowed = 0x02
	socksReplyRefused    = 0x05
	socksReplyCmdUnsupp  = 0x07
	socksReplyAddrUnsupp = 0x08
	socksMaxMethods      = 255
	socksMaxDomain       = 255
)
