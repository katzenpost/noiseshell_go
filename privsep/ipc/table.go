package ipc

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
)

// Flags of a Table entry.
type Flags uint8

const (
	// Permit allows the request now; without it the request is fatal.
	Permit Flags = 1 << iota
	// Once clears Permit after one dispatch.
	Once
)

// Handler serves one request. It sends the reply itself. A non-nil error
// is fatal for the connection.
type Handler func(c *Conn, body []byte, fd *os.File) error

// Entry is one request type's policy and handler.
type Entry struct {
	Flags   Flags
	Handler Handler
}

// Table is the permitted-request state machine of one serving side.
type Table map[Type]*Entry

// ErrViolation is an unknown or unpermitted request, or a handler
// failure: the connection is closed and the server returns it.
var ErrViolation = errors.New("ipc: protocol violation")

// Permit sets Permit on the given types (a handler advancing the state).
func (t Table) Permit(types ...Type) {
	for _, typ := range types {
		if e, ok := t[typ]; ok {
			e.Flags |= Permit
		}
	}
}

// Serve dispatches requests on c until the peer closes (nil) or a
// violation happens (ErrViolation, logged, c closed).
func Serve(c *Conn, table Table, log *slog.Logger) error {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	for {
		typ, body, fd, err := c.Recv()
		if errors.Is(err, ErrClosed) {
			return nil
		}
		if err != nil {
			log.Error("ipc: fatal", "err", err)
			c.Close()
			return fmt.Errorf("%w: %v", ErrViolation, err)
		}
		e, ok := table[typ]
		if !ok || e.Flags&Permit == 0 {
			if fd != nil {
				fd.Close()
			}
			log.Error("ipc: unpermitted request", "type", typ, "known", ok)
			c.Close()
			return fmt.Errorf("%w: unpermitted request type %d", ErrViolation, typ)
		}
		if e.Flags&Once != 0 {
			e.Flags &^= Permit
		}
		if err := e.Handler(c, body, fd); err != nil {
			log.Error("ipc: request failed", "type", typ, "err", err)
			c.Close()
			return fmt.Errorf("%w: type %d: %v", ErrViolation, typ, err)
		}
	}
}
