// Package relay carries the ciphertext of one connection between the
// transport role, which owns the network connection, and the session
// role, which owns the cipher state, over the socketpair between them
// (PLAN section 4 step 4). The transport process cannot decrypt; it moves
// opaque bytes, so the relay must preserve which stream each byte belongs
// to.
//
// Two shapes, chosen by the transport:
//
//   - A bare stream (tcp, socks) is a plain byte relay: Plain copies the
//     network connection and the socketpair in both directions, and the
//     session side (Conn) is a bare transport.Conn over the socketpair.
//
//   - A multiplexed transport (quic) needs the stream boundaries, so the
//     relay frames the socketpair: u64be stream id || u8 flag || u32be
//     length || payload, with flags open, data, fin (the sender will write
//     no more on the stream) and reset (the stream is finished). Bridge,
//     on the transport side, splices the real transport.Multiplexed
//     connection to the frames; Conn, on the session side, presents a
//     transport.Multiplexed over them whose stream ids are the real
//     transport's ids, so the session's per-stream Noise keys match the
//     client's. The control stream (id 0) is implicit on both ends.
//
// A session-initiated OpenStream is not supported: in the session role
// every channel and the control stream are opened by the client, and the
// id of a server-opened stream could not be made to match the client's
// key derivation. The session's multiplexer never opens one.
package relay
