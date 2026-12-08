package socks

import "github.com/katzenpost/noiseshell_go/internal/transport"

// New is the registered constructor. Stub until phase 2.
func New(_ transport.Options) (transport.Transport, error) {
	return nil, transport.ErrNotImplemented
}
