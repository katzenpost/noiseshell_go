package frame

import (
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// batchDecMode decodes a record's array into raw items; each item then
// goes through Unmarshal with its strict limits.
var batchDecMode = mustBatchDecMode()

func mustBatchDecMode() cbor.DecMode {
	dm, err := cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		TagsMd:           cbor.TagsForbidden,
		MaxArrayElements: MaxFramesPerRecord,
		MaxNestedLevels:  maxNestedLevels,
		UTF8:             cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}

// EncodeBatch is a record plaintext: the CBOR array header for the items
// followed by the already encoded frames (spec section 4.1).
func EncodeBatch(items [][]byte) []byte {
	n := len(items)
	size := 0
	for _, it := range items {
		size += len(it)
	}
	out := make([]byte, 0, BatchHeaderMax+size)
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

// DecodeBatch splits a record plaintext into frames.
func DecodeBatch(b []byte) ([]Frame, error) {
	var items []cbor.RawMessage
	if err := batchDecMode.Unmarshal(b, &items); err != nil {
		return nil, fmt.Errorf("frame: record batch: %w", err)
	}
	frames := make([]Frame, 0, len(items))
	for _, it := range items {
		f, err := Unmarshal(it)
		if err != nil {
			return nil, err
		}
		frames = append(frames, f)
	}
	return frames, nil
}
