package relay

const (
	// headerSize is the u64be stream id, u8 flag and u32be length.
	headerSize = 13

	// Flags of a frame.
	flagOpen  = 0 // the stream now exists
	flagData  = 1 // payload is stream bytes
	flagFin   = 2 // the sender writes no more on the stream (half-close)
	flagReset = 3 // the stream is finished in both directions
	// A session-side open: the session asks the transport to open a real
	// stream (id is a request token), the transport answers with the real
	// stream id as an 8-byte payload, or an empty payload for failure, and
	// both ends then know the stream under its real id.
	flagOpenRequest = 4
	flagOpenReply   = 5
	// openReplySize is the payload of a successful open reply.
	openReplySize = 8

	// MaxFramePayload bounds one data frame's payload. The relay moves
	// stream bytes, not records: the pump reads in chunks no larger than
	// this, so a large Noise message (up to noise.MaxMessageSize, a
	// Classic McEliece handshake message is about 1.3 MiB) spans frames.
	MaxFramePayload = 64 * 1024

	// StreamBufferLimit is how many unread bytes one virtual stream buffers
	// before the frame reader pauses (back pressure, at the cost of
	// head-of-line blocking across streams on the shared socketpair). It is
	// the nativemux read buffer, so a stream rarely blocks before the
	// multiplexer itself pauses.
	StreamBufferLimit = 2 * 1024 * 1024

	// controlStreamID is the stream the handshake ran on; it carries the
	// multiplexer's control frames and exists on both ends without an open
	// frame.
	controlStreamID = 0
)
