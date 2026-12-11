package inbandmux

import (
	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/noise"
)

const (
	// MaxRecordSize is the largest record body (ciphertext) a receiver
	// accepts.
	MaxRecordSize = noise.MaxMessageSize
	// aeadOverhead is the tag of both Noise ciphers.
	aeadOverhead = 16
	// MaxRecordPlaintext is the largest CBOR batch a record can carry.
	MaxRecordPlaintext = MaxRecordSize - aeadOverhead
	// DefaultRecordPlaintext is the batch size the coalescer fills before
	// it sends a record (about 64 KiB); larger records are legal but only
	// add latency and buffering.
	DefaultRecordPlaintext = noise.DefaultRecordPlaintext
	// MaxFramesPerRecord bounds the batch array on decode (frame).
	MaxFramesPerRecord = frame.MaxFramesPerRecord
	// MaxQueuedControl caps the control frames (pong, open_err,
	// global_reply) queued in answer to the peer: a peer that keeps
	// asking and never reads fails the connection rather than growing the
	// queue without bound.
	MaxQueuedControl = 4096
	// arrayHeaderMax is the longest CBOR array header a batch needs.
	arrayHeaderMax = frame.BatchHeaderMax

	// RekeyAfterBytes and RekeyInterval are the shared budgets (mux).
	RekeyAfterBytes = mux.RekeyAfterBytes
	RekeyInterval   = mux.RekeyInterval
)
