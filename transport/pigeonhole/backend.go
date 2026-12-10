//go:build pigeonhole

package pigeonhole

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/katzenpost/hpqc/bacap"
)

// Pigeonhole is the mixnet seam: what the transport needs from Pigeonhole
// storage, shaped like the katzenpost pigeonservice/common.Pigeonhole
// interface it was first written against. The thin client provides it in
// production (thinBackend); tests use an in-memory network.
type Pigeonhole interface {
	// NewStream creates a fresh stream: its write capability, read
	// capability and first index.
	NewStream() (*bacap.WriteCap, *bacap.ReadCap, *bacap.MessageBoxIndex, error)
	// Write writes one box and returns the index after it. Writing a box
	// that already holds the same data succeeds.
	Write(ctx context.Context, writeCap *bacap.WriteCap, idx *bacap.MessageBoxIndex, plaintext []byte) (*bacap.MessageBoxIndex, error)
	// Read reads one box once, without waiting for it to be written, and
	// returns its plaintext and the index after it. It returns
	// ErrBoxNotFound for a box nobody has written, or ErrTombstone with the
	// index after it.
	Read(ctx context.Context, readCap *bacap.ReadCap, idx *bacap.MessageBoxIndex) ([]byte, *bacap.MessageBoxIndex, error)
	// Tombstone overwrites one box with a tombstone.
	Tombstone(ctx context.Context, writeCap *bacap.WriteCap, idx *bacap.MessageBoxIndex) error
	// MaxPlaintext is the largest plaintext one box holds.
	MaxPlaintext() int

	// The Contact Voucher operations: pure cryptography, which kpclientd
	// serves from hpqc/voucher without mixnet traffic.

	// VoucherMint mints a voucher for the stream messageWriteCap writes.
	VoucherMint(ctx context.Context, messageWriteCap *bacap.WriteCap, displayName string) (*MintResult, error)
	// VoucherDeriveStream derives a voucher's rendezvous stream.
	VoucherDeriveStream(ctx context.Context, voucher []byte) (*bacap.WriteCap, *bacap.ReadCap, error)
	// VoucherInduct checks the payload read from box 0 and seals whoReply
	// to the voucher's minter.
	VoucherInduct(ctx context.Context, voucher, payload, whoReply []byte) (*InductResult, error)
	// VoucherOpen opens the sealed reply with the minter's secret key.
	VoucherOpen(ctx context.Context, secretKey, sealedReply []byte, messageWriteCap *bacap.WriteCap) (*OpenResult, error)
}

// MintResult is a minted voucher: the code handed over out of band, the
// payload for box 0 of its rendezvous stream, that stream's write cap, and
// the secret key that opens the reply.
type MintResult struct {
	Voucher         []byte
	Payload         []byte
	VoucherWriteCap *bacap.WriteCap
	SecretKey       []byte
}

// InductResult is an induction: the minter's stream as the salt moved it,
// and the sealed reply to write from box 1.
type InductResult struct {
	MutatedReadCap *bacap.ReadCap
	SealedReply    []byte
}

// OpenResult is an opened reply: the inductor's WhoReply and the minter's
// write cap as the salt moved it.
type OpenResult struct {
	WhoReply        []byte
	MutatedWriteCap *bacap.WriteCap
}

var (
	// ErrBoxNotFound reports a read of a box nobody has written yet.
	ErrBoxNotFound = errors.New("pigeonhole: box not found")
	// ErrTombstone reports a read of a box its owner tombstoned.
	ErrTombstone = errors.New("pigeonhole: box is a tombstone")
)

// sleepJitter waits for d plus up to a quarter more, or until ctx ends;
// the jitter keeps many readers from asking in lockstep.
func sleepJitter(ctx context.Context, d time.Duration) error {
	d += time.Duration(rand.Int64N(int64(d)/4 + 1))
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// readWait reads a box, waiting until it is written: each attempt is a
// fresh read every interval (the daemon's own retry is tied to one replica
// epoch and would stall across an epoch change). A tombstone is returned as
// ErrTombstone with the index after it. Other failures are retried every
// RetryInterval until ctx ends.
func readWait(ctx context.Context, ph Pigeonhole, readCap *bacap.ReadCap, idx *bacap.MessageBoxIndex, interval time.Duration) ([]byte, *bacap.MessageBoxIndex, error) {
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	for {
		plaintext, next, err := ph.Read(ctx, readCap, idx)
		switch {
		case err == nil, errors.Is(err, ErrTombstone):
			return plaintext, next, err
		case ctx.Err() != nil:
			return nil, nil, ctx.Err()
		case errors.Is(err, ErrBoxNotFound):
			err = sleepJitter(ctx, interval)
		default:
			err = sleepJitter(ctx, RetryInterval)
		}
		if err != nil {
			return nil, nil, err
		}
	}
}

// writeRetry writes a box, retrying failures every RetryInterval until ctx
// ends; a repeated write of the same box is an idempotent success.
func writeRetry(ctx context.Context, ph Pigeonhole, writeCap *bacap.WriteCap, idx *bacap.MessageBoxIndex, plaintext []byte) (*bacap.MessageBoxIndex, error) {
	for {
		next, err := ph.Write(ctx, writeCap, idx, plaintext)
		if err == nil {
			return next, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err := sleepJitter(ctx, RetryInterval); err != nil {
			return nil, err
		}
	}
}
