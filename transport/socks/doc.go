// Package socks is the client-side transport for Tor and any SOCKS5 proxy:
// it dials through Options.Proxy (socks5://host:port, optionally with
// user:password) to a destination such as xyz.onion:7447 and shares the
// stream code with tcp. The destination is handed to the proxy as a host
// name, never resolved locally, so .onion names work and no DNS leaks. It
// has no Listen; the server side is the tcp listener. Binding() is nil.
package socks
