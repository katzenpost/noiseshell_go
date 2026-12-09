// Package inbandmux implements mux.Mux over a bare transport.Conn (tcp,
// socks): one Noise stream whose records carry batches of CBOR frames from
// many channels, credit-based flow control per channel per direction, and
// eof/eor half-close frames. Stub until phase 1.
package inbandmux
