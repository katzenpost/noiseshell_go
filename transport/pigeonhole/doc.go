// Package pigeonhole is the transport over Katzenpost Pigeonhole channels
// (PLAN sections 3.1 and 10, phase 4c; research/05 section 1), reached
// through a local kpclientd by way of the thinclient package. It implements
// transport.Conn as a byte stream (D9): the message framing of boxes is
// hidden beneath it.
//
// A Pigeonhole stream is single-writer and append-only, so a connection is
// two streams, one per direction. Addressing is a rendezvous stream the
// listener reads: its address, "pigeonhole:<base64url>", carries that
// stream's write capability and first index, so a dialer can append a
// connect box to it. The dialer creates the connection's two streams and
// writes a connect box naming the read capability of the one it writes and
// the write capability of the one it reads; the listener's Accept polls the
// rendezvous stream for connect boxes. Anyone holding an address can
// therefore write connect boxes and read other dialers' (they carry only
// capabilities to streams of Noise ciphertext); hand each client its own
// listener address where that matters.
//
// Bytes are packed into boxes of the network's MaxPlaintext: a u16be
// length, the data, zero padding. Caps().RecordSizeHint is one box, so a
// Noise record fills a box when the sender has that much; RTTHint is about
// 30 s (one write and one read across the mixnet is nearer a minute, PLAN
// 3.1), so handshake and idle timers stretch to minutes and an interactive
// shell is unrealistic: exec and file mode are the use cases.
//
// Indices and capabilities persist through a StateStore (a directory of
// files, or memory in tests) after every box, so a listener's address is
// stable across restarts and a Conn can be rebuilt with Resume. The mixnet
// behind the transport is the Pigeonhole interface (shaped like the
// katzenpost pigeonservice seam): the thin client to kpclientd in
// production, an in-memory network in tests.
package pigeonhole
