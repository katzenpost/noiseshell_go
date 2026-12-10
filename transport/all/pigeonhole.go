//go:build pigeonhole

package all

import (
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/pigeonhole"
)

// addOptional registers the pigeonhole transport.
func addOptional(r transport.Registry) { r[transport.NamePigeonhole] = pigeonhole.New }
