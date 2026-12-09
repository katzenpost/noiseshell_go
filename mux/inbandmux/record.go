package inbandmux

import (
	"fmt"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
)

// encodeBatch and decodeBatch are the record plaintext codec (frame); a
// malformed batch is the peer's protocol violation.
func encodeBatch(items [][]byte) []byte { return frame.EncodeBatch(items) }

func decodeBatch(b []byte) ([]frame.Frame, error) {
	frames, err := frame.DecodeBatch(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", mux.ErrProtocol, err)
	}
	return frames, nil
}
