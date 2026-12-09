// Package mux is the one interface the channel layer is written against
// (PLAN section 3.3, D1). It has two implementations, both producing the
// same channel objects and passing the same test suite:
//
//   - nativemux: the transport Conn is Multiplexed (quic). Each channel is a
//     transport stream with its own derived Noise keys; stream
//     ControlStreamID carries open, close, requests and replies. Flow
//     control and half-close are the transport's.
//   - inbandmux: the transport is a bare stream (tcp, socks). All traffic
//     is a sequence of Noise records, each carrying a batch of CBOR frames
//     from any channels, with credit-based flow control per channel per
//     direction (InitialWindow, frame.MaxPayload) and explicit eof/eor
//     half-close frames.
//
// Buffering (PLAN section 3.3a): a channel looks like a byte stream to its
// user; on the wire one coalescer per connection batches frames into Noise
// records and flushes on a timer derived from Caps().RTTHint, clamped
// between FlushFloor and the transport-dependent ceiling. Flush exists on
// the Mux, not on channels. Both implementations are stubs until phase 1.
package mux
