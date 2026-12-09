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
// Stages (SEDA): channel writers append encoded frames to their channel's
// queue, connection-wide frames to the control queue; one coalescer
// goroutine drains the queues into records on the mosh send clock
// (mux.SendInterval after mux.CollectionDelay), or at once when a record
// is full, when a control frame was queued (mux.FlushesNow: open, open_ok,
// open_err, request, reply, global, global_reply, eof, eor, close, ping,
// pong, taking the data queued before it along) or when Flush is called,
// and writes each record with one Write; one receive goroutine reads
// records, decrypts, splits the batch and dispatches each frame into
// channel buffers. The per-channel windows are the only deep buffers; the
// queues are bounded by them.
//
// Priority (phase 5a, PLAN 3.4): a record is filled from the control queue
// first (frames with no ordering relation to a channel's frames: credit,
// global, global_reply, ping, pong), then from channels of
// mux.PriorityType (the interactive session), then from the rest, each
// list rotated for fairness. Everything the channel state machine
// (chanfsm) sends keeps its order within the channel (open, open_ok,
// data, stderr, eof, eor, close, request, reply), so an exit_status request
// still follows the last output; the cost is that a channel's own control
// frames wait behind its own queued data, at most one credit window.
//
// Channel ids: each side numbers the channels it opens; every frame's ch
// field is the recipient's id for that channel, as in RFC 4254. open
// carries the opener's id, open_ok carries the opener's id in ch and the
// acceptor's in peer_ch.
package inbandmux
