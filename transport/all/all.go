// Package all builds the Registry of the three MVP transports and, in a
// build with -tags pigeonhole, the experimental pigeonhole transport
// (phase 4c). It lives below the transport subpackages so that package
// transport stays free of imports of its implementations.
package all

import (
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/quic"
	"github.com/katzenpost/noiseshell_go/transport/socks"
	"github.com/katzenpost/noiseshell_go/transport/tcp"
)

// Registry returns the name-to-constructor map for quic, tcp and socks,
// and pigeonhole when built with its tag.
func Registry() transport.Registry {
	r := transport.Registry{
		transport.NameQUIC:  quic.New,
		transport.NameTCP:   tcp.New,
		transport.NameSOCKS: socks.New,
	}
	addOptional(r)
	return r
}
