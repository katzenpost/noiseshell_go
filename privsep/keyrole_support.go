package privsep

import (
	"fmt"
	"io"
	"os"

	"github.com/katzenpost/hpqc/kem/schemes"

	"github.com/katzenpost/noiseshell_go/agent"
)

// maxKeyFile bounds the host key file the key role reads: a Classic
// McEliece key file is about 1.8 MB (the public key, base64, is in its
// header).
const maxKeyFile = 8 << 20

// readAll reads a whole descriptor, bounded so a wrong fd cannot exhaust
// memory.
func readAll(f *os.File) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err == nil && len(b) > maxKeyFile {
		err = fmt.Errorf("privsep: key file exceeds %d bytes", maxKeyFile)
	}
	return b, err
}

// decapSize is the ciphertext size the host KEM expects, or 0 if unknown.
func decapSize(b agent.Backend) int {
	s := schemes.ByName(b.Scheme())
	if s == nil {
		return 0
	}
	return s.CiphertextSize()
}
