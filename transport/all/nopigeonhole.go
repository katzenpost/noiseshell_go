//go:build !pigeonhole

package all

import "github.com/katzenpost/noiseshell_go/transport"

// addOptional registers nothing: this build has no pigeonhole transport.
func addOptional(transport.Registry) {}
