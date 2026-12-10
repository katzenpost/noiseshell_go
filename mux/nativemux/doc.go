// Package nativemux implements mux.Mux over a transport.Conn that is also
// transport.Multiplexed (quic): one transport stream per channel, each with
// its own Noise cipher states derived by noise.StreamCipher from the stream
// id, and the control stream (mux.ControlStreamID, the Conn itself) for
// connection-wide frames (PLAN sections 3.3, D1).
//
// Wire format, identical in shape to inbandmux: every stream carries
// records "u32be length || ciphertext", the ciphertext being that stream's
// cipher state encrypting one CBOR array of frame envelopes. A record whose
// batch ends with rekey is the last under the sender's current key for
// that stream; streams rekey independently (byte and time budgets,
// mux.RekeyAfterBytes and mux.RekeyInterval).
//
// Which frames go where:
//
//   - Control stream: ping, pong, global, global_reply, rekey. Nothing
//     channel-scoped travels here, so a stalled channel never blocks the
//     connection's control plane.
//   - Channel stream: the opener's first record is open; the acceptor's
//     first record is open_ok or open_err. Then data, stderr, eof, eor,
//     close, request, reply and rekey, all scoped to this one channel and
//     therefore ordered with its data: an exit_status request sent after
//     the last output is read after it, as on inbandmux. credit is never
//     sent; flow control is the transport's, which the mux honours by
//     reading no further record while a channel's unread buffer exceeds
//     mux.InitialWindow.
//
// Putting open on the channel stream rather than the control stream means
// the acceptor learns the channel type from the stream that carries it and
// no cross-stream matching is needed (QUIC does not order one stream
// against another). Channel ids are the transport stream ids and are the
// same on both sides; the ch field of every frame carries it. stderr is
// a frame kind on the same stream rather than a second stream per channel,
// which keeps Channel.Stderr an ordinary io.ReadWriter and avoids pairing
// two streams. eof is a frame, not the transport's FIN, because requests
// (exit_status) follow it on the same stream; close is a frame followed by
// CloseWrite, and a bare FIN from the peer counts as its close.
//
// Flush is a no-op: QUIC packetises and coalesces stream data itself, so
// every frame is written as its own record as soon as it is produced. The
// phase 5a send-clock rule (mux.FlushesNow: control frames leave at once)
// therefore holds trivially, and the output-pacing property (PLAN 3.4)
// comes from the transport: a channel whose stream window is exhausted
// blocks its writer, while the other channels' streams and the control
// stream carry keystrokes and requests unaffected.
package nativemux
