package nativemux

import (
	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/noise"
)

const (
	// MaxRecordSize is the largest record body (ciphertext) a receiver
	// accepts; records here carry the frames of one send call, far less.
	MaxRecordSize = noise.MaxMessageSize
	// aeadOverhead is the tag of both Noise ciphers.
	aeadOverhead = 16
	// MaxRecordPlaintext is the largest CBOR batch a record can carry.
	MaxRecordPlaintext = MaxRecordSize - aeadOverhead
	// MaxFramesPerRecord bounds the batch array on decode (frame).
	MaxFramesPerRecord = frame.MaxFramesPerRecord

	// ReadBufferLimit is how many unread bytes a channel buffers (data plus
	// stderr) before its reader stops taking records off the stream, so
	// the transport's flow control engages. It is the inbandmux window.
	ReadBufferLimit = mux.InitialWindow

	// RekeyAfterBytes and RekeyInterval are the shared budgets (mux),
	// applied per stream.
	RekeyAfterBytes = mux.RekeyAfterBytes
	RekeyInterval   = mux.RekeyInterval

	// Window is the value sent in the open and open_ok frames' window
	// field, which nativemux does not use; it is the read buffer limit so
	// a reader of a capture sees a meaningful number.
	Window uint32 = ReadBufferLimit

	// arrayHeaderMax is the longest CBOR array header a batch needs.
	arrayHeaderMax = frame.BatchHeaderMax
)
