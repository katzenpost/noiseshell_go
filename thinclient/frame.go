//go:build pigeonhole

package thinclient

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"
)

// The framing is upstream's (client/thin/thin.go writeMessage and
// readMessage): a 4-byte big-endian length, then the CBOR message encoded
// with fxamacker/cbor's default options, which keep struct fields in
// declaration order. The project's deterministic frame.EncMode would sort
// the keys; the daemon would not mind, but the upstream test vectors are
// written in declaration order, so this package encodes as upstream does.

// Marshal encodes a message as the daemon expects.
func Marshal(v any) ([]byte, error) { return cbor.Marshal(v) }

// Unmarshal decodes a message as the daemon writes it; unknown keys are
// ignored.
func Unmarshal(b []byte, v any) error { return cbor.Unmarshal(b, v) }

// WriteFrame writes one length-prefixed message.
func WriteFrame(w io.Writer, v any) error {
	blob, err := Marshal(v)
	if err != nil {
		return err
	}
	if len(blob) > MaxMessageSize {
		return ErrFrameTooLarge
	}
	buf := make([]byte, LengthPrefixSize+len(blob))
	binary.BigEndian.PutUint32(buf, uint32(len(blob)))
	copy(buf[LengthPrefixSize:], blob)
	_, err = w.Write(buf)
	return err
}

// ReadFrame reads one length-prefixed message into v.
func ReadFrame(r io.Reader, v any) error {
	var prefix [LengthPrefixSize]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n > MaxMessageSize {
		return fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, n)
	}
	blob := make([]byte, n)
	if _, err := io.ReadFull(r, blob); err != nil {
		return err
	}
	return Unmarshal(blob, v)
}
