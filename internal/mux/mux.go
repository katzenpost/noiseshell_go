package mux

import (
	"context"
	"errors"

	"github.com/katzenpost/noiseshell_go/internal/transport"
)

// ErrNotImplemented is returned by both implementations until phase 1.
var ErrNotImplemented = errors.New("mux: not implemented")

// Mux presents one authenticated connection as independent channel
// streams. The channel layer does not know which implementation it is on.
type Mux interface {
	// OpenStream opens a new channel stream to the peer.
	OpenStream(ctx context.Context) (transport.Stream, error)
	// AcceptStream returns the next channel stream the peer opened.
	AcceptStream(ctx context.Context) (transport.Stream, error)
	// Control returns the stream that carries open, close, request and
	// reply frames (stream ControlStreamID on nativemux).
	Control() transport.Stream
	// Flush sends what the coalescer holds. Only protocol boundaries call
	// it (end of handshake payload, exit status); applications never do.
	Flush() error
	Close() error
}
