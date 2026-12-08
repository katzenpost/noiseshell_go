package inbandmux

import (
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"github.com/katzenpost/noiseshell_go/internal/frame"
	"github.com/katzenpost/noiseshell_go/internal/mux"
)

// batchDecMode decodes the record's array into raw items; each item then
// goes through frame.Unmarshal with its strict limits.
var batchDecMode = mustBatchDecMode()

func mustBatchDecMode() cbor.DecMode {
	dm, err := cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		TagsMd:           cbor.TagsForbidden,
		MaxArrayElements: MaxFramesPerRecord,
		MaxNestedLevels:  8,
		UTF8:             cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}

// encodeBatch writes the CBOR array header for n items followed by the
// already-encoded items.
func encodeBatch(items [][]byte) []byte {
	n := len(items)
	size := 0
	for _, it := range items {
		size += len(it)
	}
	out := make([]byte, 0, arrayHeaderMax+size)
	switch {
	case n < cborOneByteLen:
		out = append(out, byte(cborArrayMajor|n))
	case n < 1<<8:
		out = append(out, cborArrayMajor|cborOneByteLen, byte(n))
	default:
		out = append(out, cborArrayMajor|cborTwoByteLen, byte(n>>8), byte(n))
	}
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

// decodeBatch splits a record plaintext into frames.
func decodeBatch(b []byte) ([]frame.Frame, error) {
	var items []cbor.RawMessage
	if err := batchDecMode.Unmarshal(b, &items); err != nil {
		return nil, fmt.Errorf("%w: record batch: %v", mux.ErrProtocol, err)
	}
	frames := make([]frame.Frame, 0, len(items))
	for _, it := range items {
		f, err := frame.Unmarshal(it)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", mux.ErrProtocol, err)
		}
		frames = append(frames, f)
	}
	return frames, nil
}
