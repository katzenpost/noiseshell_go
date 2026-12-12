//go:build pigeonhole

package thintest

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"

	"github.com/katzenpost/katzenpost/client/thin"
)

// Wire sizes of kpclientd's protocol (client/thin/thin.go).
const (
	lengthPrefixSize   = 4
	sessionTokenLength = 16
	seedLength         = 32
)

// writeFrame sends one length-prefixed CBOR message, as the daemon does.
func writeFrame(w io.Writer, v any) error {
	blob, err := cbor.Marshal(v)
	if err != nil {
		return err
	}
	buf := make([]byte, lengthPrefixSize+len(blob))
	binary.BigEndian.PutUint32(buf, uint32(len(blob)))
	copy(buf[lengthPrefixSize:], blob)
	_, err = w.Write(buf)
	return err
}

// readFrame reads one length-prefixed CBOR message.
func readFrame(r io.Reader, v any) error {
	var prefix [lengthPrefixSize]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n > thin.MaxMessageSize {
		return fmt.Errorf("thintest: %d-byte frame", n)
	}
	blob := make([]byte, n)
	if _, err := io.ReadFull(r, blob); err != nil {
		return err
	}
	return cbor.Unmarshal(blob, v)
}
