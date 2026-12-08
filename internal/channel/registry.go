package channel

import (
	"errors"
	"fmt"

	"github.com/katzenpost/noiseshell_go/internal/mux"
)

// Errors of the registry.
var (
	ErrUnknownType    = errors.New("channel: unknown channel type")
	ErrNotImplemented = errors.New("channel: type not implemented in this phase")
)

// Opener handles a peer's open for one channel type: it accepts or
// rejects the Incoming and runs the channel.
type Opener interface {
	Open(in mux.Incoming) error
}

// OpenerFunc adapts a function to Opener.
type OpenerFunc func(in mux.Incoming) error

// Open implements Opener.
func (f OpenerFunc) Open(in mux.Incoming) error { return f(in) }

// Registry maps a channel type to its Opener.
type Registry map[string]Opener

// DefaultRegistry registers the v1 types that exist so far: session and
// file as stubs that reject with OpenErrRefused until phases 2 and 4.
func DefaultRegistry() Registry {
	return Registry{
		TypeSession: OpenerFunc(notImplemented),
		TypeFile:    OpenerFunc(notImplemented),
	}
}

func notImplemented(in mux.Incoming) error {
	if err := in.Reject(mux.OpenErrRefused, rejectNotImplemented); err != nil {
		return err
	}
	return fmt.Errorf("%w: %s", ErrNotImplemented, in.Type())
}

// Serve routes one incoming open: unknown types are rejected with
// OpenErrUnknownType and ErrUnknownType is returned.
func (r Registry) Serve(in mux.Incoming) error {
	o, ok := r[in.Type()]
	if !ok {
		if err := in.Reject(mux.OpenErrUnknownType, "unknown channel type "+in.Type()); err != nil {
			return err
		}
		return fmt.Errorf("%w %q", ErrUnknownType, in.Type())
	}
	return o.Open(in)
}
