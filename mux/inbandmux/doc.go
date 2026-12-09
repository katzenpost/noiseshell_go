// Package inbandmux implements mux.Mux over a bare transport.Conn (tcp,
// socks): one Noise stream whose records carry batches of CBOR frames from
// many channels, credit-based flow control per channel per direction, and
// eof/eor half-close frames (PLAN sections 3.3, 3.3a, 3.3b).
//
// Wire format: record = u32be length || ciphertext, where ciphertext is
// the Session's stream-0 CipherState encrypting (no associated data) one
// CBOR array of frame envelopes (frame). Records are at most
// MaxRecordSize bytes of ciphertext; the sender batches up to
// DefaultRecordPlaintext. A record whose batch ends with a
// rekey frame is the last one under the sender's current key; the receiver
// rekeys its receive state after processing that record.
//
// Stages (SEDA): channel writers append encoded frames to the connection's
// pending queue; one coalescer goroutine drains it into records on the
// mosh send clock (mux.SendInterval after mux.CollectionDelay, or at once
// when a record is full or Flush is called) and writes each record with one
// Write; one receive goroutine reads records, decrypts, splits the batch
// and dispatches each frame into channel buffers. The per-channel windows
// are the only deep buffers; the pending queue is bounded by them.
//
// Channel ids: each side numbers the channels it opens; every frame's ch
// field is the recipient's id for that channel, as in RFC 4254. open
// carries the opener's id, open_ok carries the opener's id in ch and the
// acceptor's in peer_ch.
package inbandmux
