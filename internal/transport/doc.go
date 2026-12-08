// Package transport is the seam between noisesh and the network (PLAN
// section 3.1, D1, D8, D9). A transport delivers one reliable, ordered,
// bidirectional byte stream between an initiator and a responder, plus
// Close. Transports with native streams (quic) additionally implement
// Multiplexed, which the channel layer detects by type assertion and uses
// through mux/nativemux; bare streams (tcp, socks) go through mux/inbandmux.
//
// The MVP ships three in-process transports, registered by name in a
// Registry (see package all): "quic" (default), "tcp" and "socks". The
// interface shape is chosen so a later out-of-process adapter and transports
// such as Reticulum or Katzenpost pigeonhole can implement it without
// changing any caller.
package transport
