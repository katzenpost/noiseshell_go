// Package socks is the client-side transport for Tor and any SOCKS5 proxy:
// it dials through Options.Proxy to a destination such as xyz.onion:7447
// and shares the stream code with tcp. It has no Listen; the server side is
// the tcp listener. Binding() is nil. Phase 2 implements it; stub.
package socks
