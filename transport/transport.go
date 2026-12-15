package transport

import (
	"context"
	"io"
	"os"
	"time"
)

// Caps describes a transport's advisory characteristics (PLAN D9).
type Caps struct {
	// RTTHint drives handshake and idle timers: ~1ms QUIC, seconds over
	// Tor, ~30s pigeonhole.
	RTTHint time.Duration
	// RecordSizeHint is the preferred Noise record size on the wire;
	// 0 means no preference.
	RecordSizeHint int
}

// Conn is one reliable, ordered byte stream to a peer.
type Conn interface {
	io.ReadWriteCloser
	// SetDeadline is cancellation, as net.Conn does it.
	SetDeadline(t time.Time) error
	Caps() Caps
	// Binding returns channel-binding bytes for the Noise prologue, or
	// nil when the transport has none (tcp, socks).
	Binding() []byte
	RemoteAddr() string
}

// Dialer opens connections.
type Dialer interface {
	Dial(ctx context.Context, addr string) (Conn, error)
}

// Listener accepts connections.
type Listener interface {
	Accept(ctx context.Context) (Conn, error)
	Addr() string
	Close() error
}

// Multiplexed is implemented by transports with native streams (quic).
// Checked by type assertion on a Conn.
type Multiplexed interface {
	OpenStream(ctx context.Context) (Stream, error)
	AcceptStream(ctx context.Context) (Stream, error)
}

// Stream is one native transport stream with half-close.
type Stream interface {
	io.ReadWriteCloser
	CloseWrite() error
	ID() uint64
}

// Transport is what a registered constructor returns: it dials and listens.
// Bind and ListenFile split Listen in two so that a privileged process can
// open the socket and hand it to an unprivileged one as a descriptor (PLAN
// section 4): Bind opens the listening socket for addr and returns it
// without serving on it; ListenFile serves on such a socket, inherited or
// not, and owns it from then on. Listen is Bind followed by ListenFile.
type Transport interface {
	Dialer
	Listen(ctx context.Context, addr string) (Listener, error)
	Bind(ctx context.Context, addr string) (*os.File, error)
	ListenFile(f *os.File) (Listener, error)
}

// Options are the transport settings a [[host]] or [[listener]] entry can
// carry. socks uses Proxy; pigeonhole uses Daemon and, on a listener,
// StateDir; quic uses IdleTimeout.
type Options struct {
	// Proxy is a SOCKS5 proxy URL such as socks5://127.0.0.1:9050.
	Proxy string
	// Daemon is the kpclientd socket.
	Daemon string
	// StateDir holds a pigeonhole listener's service key and database.
	StateDir string
	// IdleTimeout is how long a quic connection may go without a packet
	// from the peer before it is closed; zero is the transport's default.
	IdleTimeout time.Duration
}

// Constructor builds a Transport from its options.
type Constructor func(opts Options) (Transport, error)
