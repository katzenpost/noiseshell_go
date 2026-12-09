// Package all builds the Registry of the three MVP transports. It lives
// below the transport subpackages so that package transport stays free of
// imports of its implementations.
package all

import (
	"github.com/katzenpost/noiseshell_go/internal/transport"
	"github.com/katzenpost/noiseshell_go/internal/transport/quic"
	"github.com/katzenpost/noiseshell_go/internal/transport/socks"
	"github.com/katzenpost/noiseshell_go/internal/transport/tcp"
)

// Registry returns the name-to-constructor map for quic, tcp and socks.
func Registry() transport.Registry {
	return transport.Registry{
		transport.NameQUIC:  quic.New,
		transport.NameTCP:   tcp.New,
		transport.NameSOCKS: socks.New,
	}
}
