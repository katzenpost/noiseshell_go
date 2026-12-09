package privsep

import (
	"io"
	"os"

	"github.com/katzenpost/hpqc/kem/schemes"

	"github.com/katzenpost/noiseshell_go/agent"
)

// readAll reads a whole descriptor, bounded so a wrong fd cannot exhaust
// memory; a host key file is a few KiB.
func readAll(f *os.File) ([]byte, error) {
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// decapSize is the ciphertext size the host KEM expects, or 0 if unknown.
func decapSize(b agent.Backend) int {
	s := schemes.ByName(b.Scheme())
	if s == nil {
		return 0
	}
	return s.CiphertextSize()
}
