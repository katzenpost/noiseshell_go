// Package tcp is the plain TCP transport for networks where UDP is blocked,
// and the server side of the socks transport (a listener on loopback or a
// unix socket that tord forwards onion streams into). It is a bare stream:
// Binding() is nil and channels are multiplexed in band. Listen addresses
// are "tcp:host:port" or "unix:/path". Phase 2 implements it; stub.
package tcp
