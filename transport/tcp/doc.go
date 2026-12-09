// Package tcp is the plain TCP transport for networks where UDP is blocked,
// and the server side of the socks transport (a listener on loopback or a
// unix socket that tord forwards onion streams into). It is a bare stream:
// Binding() is nil and channels are multiplexed in band. Listen addresses
// are "tcp:host:port" or "unix:/path"; dial addresses are "host:port",
// "tcp:host:port" or "unix:/path". Stream exports the net.Conn wrapper so
// socks can share it (PLAN section 3.1).
package tcp
