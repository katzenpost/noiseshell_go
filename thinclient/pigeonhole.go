//go:build pigeonhole

package thinclient

import (
	"context"
	"fmt"

	"github.com/katzenpost/hpqc/bacap"
	"golang.org/x/crypto/blake2b"
)

// The Pigeonhole calls mirror client/thin/pigeonhole.go, each taking a
// context: the request is sent, and the call returns the reply that echoes
// its QueryID, or ctx.Err(). A call that has the daemon send mixnet traffic
// (StartResending*) also cancels the daemon's work when ctx ends.

// Envelope is what EncryptRead and EncryptWrite return: the courier
// envelope for one box operation, which StartResendingEncryptedMessage
// sends, its hash (the handle for cancelling), and the index after the box.
type Envelope struct {
	MessageCiphertext   []byte
	EnvelopeDescriptor  []byte
	EnvelopeHash        *[HashLength]byte
	NextMessageBoxIndex *bacap.MessageBoxIndex
}

// ResendOptions tune StartResendingEncryptedMessage.
type ResendOptions struct {
	// NoRetryOnBoxIDNotFound: a read of an unwritten box fails at once with
	// ErrBoxIDNotFound instead of the daemon retrying.
	NoRetryOnBoxIDNotFound bool
	// NoIdempotentBoxAlreadyExists: a write of an existing box fails with
	// ErrBoxAlreadyExists instead of being an idempotent success.
	NoIdempotentBoxAlreadyExists bool
	// ReplyIndex, when set, names which reply the daemon uses.
	ReplyIndex *uint8
}

// ResendResult is a completed StartResendingEncryptedMessage: the box's
// plaintext for a read, and the courier that served it.
type ResendResult struct {
	Plaintext           []byte
	CourierIdentityHash *[HashLength]byte
	CourierQueueID      []byte
}

// NewKeypair derives a write capability, its read capability and its first
// index from a SeedLength-byte seed. No mixnet traffic.
func (c *Client) NewKeypair(ctx context.Context, seed []byte) (*bacap.WriteCap, *bacap.ReadCap, *bacap.MessageBoxIndex, error) {
	if len(seed) != SeedLength {
		return nil, nil, nil, fmt.Errorf("%w: seed of %d bytes, want %d", ErrBadArgument, len(seed), SeedLength)
	}
	id, err := newQueryID()
	if err != nil {
		return nil, nil, nil, err
	}
	r, err := c.call(ctx, id, &Request{NewKeypair: &NewKeypair{QueryID: id, Seed: seed}})
	if err != nil {
		return nil, nil, nil, err
	}
	v := r.NewKeypairReply
	if v == nil {
		return nil, nil, nil, ErrWrongReply
	}
	if err := thinError(v.ErrorCode); err != nil {
		return nil, nil, nil, err
	}
	if v.WriteCap == nil || v.ReadCap == nil || v.FirstMessageIndex == nil {
		return nil, nil, nil, fmt.Errorf("%w: NewKeypairReply without capabilities", ErrWrongReply)
	}
	return v.WriteCap, v.ReadCap, v.FirstMessageIndex, nil
}

// EncryptRead builds the envelope that reads the box at idx. No mixnet
// traffic.
func (c *Client) EncryptRead(ctx context.Context, readCap *bacap.ReadCap, idx *bacap.MessageBoxIndex) (*Envelope, error) {
	if readCap == nil || idx == nil {
		return nil, fmt.Errorf("%w: nil read capability or index", ErrBadArgument)
	}
	id, err := newQueryID()
	if err != nil {
		return nil, err
	}
	r, err := c.call(ctx, id, &Request{EncryptRead: &EncryptRead{QueryID: id, ReadCap: readCap, MessageBoxIndex: idx}})
	if err != nil {
		return nil, err
	}
	v := r.EncryptReadReply
	if v == nil {
		return nil, ErrWrongReply
	}
	if err := thinError(v.ErrorCode); err != nil {
		return nil, err
	}
	return envelope(v.MessageCiphertext, v.EnvelopeDescriptor, v.EnvelopeHash, v.NextMessageBoxIndex)
}

// EncryptWrite builds the envelope that writes plaintext to the box at idx;
// an empty plaintext tombstones it. No mixnet traffic.
func (c *Client) EncryptWrite(ctx context.Context, plaintext []byte, writeCap *bacap.WriteCap, idx *bacap.MessageBoxIndex) (*Envelope, error) {
	if writeCap == nil || idx == nil {
		return nil, fmt.Errorf("%w: nil write capability or index", ErrBadArgument)
	}
	id, err := newQueryID()
	if err != nil {
		return nil, err
	}
	r, err := c.call(ctx, id, &Request{EncryptWrite: &EncryptWrite{QueryID: id, Plaintext: plaintext, WriteCap: writeCap, MessageBoxIndex: idx}})
	if err != nil {
		return nil, err
	}
	v := r.EncryptWriteReply
	if v == nil {
		return nil, ErrWrongReply
	}
	if err := thinError(v.ErrorCode); err != nil {
		return nil, err
	}
	return envelope(v.MessageCiphertext, v.EnvelopeDescriptor, v.EnvelopeHash, v.NextMessageBoxIndex)
}

func envelope(ct, desc []byte, hash *[HashLength]byte, next *bacap.MessageBoxIndex) (*Envelope, error) {
	if hash == nil || next == nil {
		return nil, fmt.Errorf("%w: envelope without hash or next index", ErrWrongReply)
	}
	return &Envelope{MessageCiphertext: ct, EnvelopeDescriptor: desc, EnvelopeHash: hash, NextMessageBoxIndex: next}, nil
}

// StartResendingEncryptedMessage sends env through the mixnet with ARQ and
// returns when the operation completes: readCap and idx name a read (the
// result carries the plaintext), writeCap a write. A failure is a
// ReplicaError or ThinError (ErrBoxIDNotFound, ErrTombstone and
// ErrBoxAlreadyExists among them). When ctx ends first, the daemon is told
// to stop and ctx.Err() is returned.
func (c *Client) StartResendingEncryptedMessage(ctx context.Context, readCap *bacap.ReadCap, writeCap *bacap.WriteCap, idx *bacap.MessageBoxIndex, env *Envelope, opts ResendOptions) (*ResendResult, error) {
	if env == nil || env.EnvelopeHash == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrBadArgument)
	}
	if (readCap == nil) == (writeCap == nil) {
		return nil, fmt.Errorf("%w: exactly one of read and write capability", ErrBadArgument)
	}
	var idxBytes []byte
	if idx != nil {
		var err error
		if idxBytes, err = idx.MarshalBinary(); err != nil {
			return nil, err
		}
	}
	id, err := newQueryID()
	if err != nil {
		return nil, err
	}
	req := &Request{StartResendingEncryptedMessage: &StartResendingEncryptedMessage{
		QueryID:                      id,
		ReadCap:                      readCap,
		WriteCap:                     writeCap,
		MessageBoxIndex:              idxBytes,
		ReplyIndex:                   opts.ReplyIndex,
		EnvelopeDescriptor:           env.EnvelopeDescriptor,
		MessageCiphertext:            env.MessageCiphertext,
		EnvelopeHash:                 env.EnvelopeHash,
		NoRetryOnBoxIDNotFound:       opts.NoRetryOnBoxIDNotFound,
		NoIdempotentBoxAlreadyExists: opts.NoIdempotentBoxAlreadyExists,
	}}
	r, err := c.call(ctx, id, req)
	if err != nil {
		if ctx.Err() != nil {
			c.cancelLater(func(cctx context.Context) error { return c.CancelResendingEncryptedMessage(cctx, env.EnvelopeHash) })
		}
		return nil, err
	}
	v := r.StartResendingEncryptedMessageReply
	if v == nil {
		return nil, ErrWrongReply
	}
	if err := resendError(v.ErrorCode); err != nil {
		return nil, err
	}
	return &ResendResult{Plaintext: v.Plaintext, CourierIdentityHash: v.CourierIdentityHash, CourierQueueID: v.CourierQueueID}, nil
}

// cancelLater runs a cancel request with its own deadline, after the
// caller's context has ended.
func (c *Client) cancelLater(cancel func(context.Context) error) {
	cctx, done := context.WithTimeout(context.Background(), CancelTimeout)
	defer done()
	_ = cancel(cctx)
}

// CancelResendingEncryptedMessage stops the resend of the envelope with
// this hash; its StartResendingEncryptedMessage fails with ErrCancelled.
func (c *Client) CancelResendingEncryptedMessage(ctx context.Context, envelopeHash *[HashLength]byte) error {
	if envelopeHash == nil {
		return fmt.Errorf("%w: nil envelope hash", ErrBadArgument)
	}
	id, err := newQueryID()
	if err != nil {
		return err
	}
	r, err := c.call(ctx, id, &Request{CancelResendingEncryptedMessage: &CancelResendingEncryptedMessage{QueryID: id, EnvelopeHash: envelopeHash}})
	if err != nil {
		return err
	}
	if r.CancelResendingEncryptedMessageReply == nil {
		return ErrWrongReply
	}
	return thinError(r.CancelResendingEncryptedMessageReply.ErrorCode)
}

// StartResendingCopyCommand has a courier copy the envelopes written to the
// temporary stream of writeCap to their destinations, and returns when the
// courier acknowledges. When ctx ends first, the daemon is told to stop.
func (c *Client) StartResendingCopyCommand(ctx context.Context, writeCap *bacap.WriteCap) error {
	if writeCap == nil {
		return fmt.Errorf("%w: nil write capability", ErrBadArgument)
	}
	id, err := newQueryID()
	if err != nil {
		return err
	}
	r, err := c.call(ctx, id, &Request{StartResendingCopyCommand: &StartResendingCopyCommand{QueryID: id, WriteCap: writeCap}})
	if err != nil {
		if ctx.Err() != nil {
			if h, herr := WriteCapHash(writeCap); herr == nil {
				c.cancelLater(func(cctx context.Context) error { return c.CancelResendingCopyCommand(cctx, h) })
			}
		}
		return err
	}
	if r.StartResendingCopyCommandReply == nil {
		return ErrWrongReply
	}
	return copyCommandError(r.StartResendingCopyCommandReply)
}

// WriteCapHash is the handle CancelResendingCopyCommand takes: BLAKE2b-256
// of the write capability's binary form.
func WriteCapHash(writeCap *bacap.WriteCap) (*[HashLength]byte, error) {
	b, err := writeCap.MarshalBinary()
	if err != nil {
		return nil, err
	}
	h := blake2b.Sum256(b)
	return &h, nil
}

// CancelResendingCopyCommand stops the copy command whose write capability
// hashes to writeCapHash.
func (c *Client) CancelResendingCopyCommand(ctx context.Context, writeCapHash *[HashLength]byte) error {
	if writeCapHash == nil {
		return fmt.Errorf("%w: nil write capability hash", ErrBadArgument)
	}
	id, err := newQueryID()
	if err != nil {
		return err
	}
	r, err := c.call(ctx, id, &Request{CancelResendingCopyCommand: &CancelResendingCopyCommand{QueryID: id, WriteCapHash: writeCapHash}})
	if err != nil {
		return err
	}
	if r.CancelResendingCopyCommandReply == nil {
		return ErrWrongReply
	}
	return thinError(r.CancelResendingCopyCommandReply.ErrorCode)
}

// NextMessageBoxIndex asks the daemon for the index after idx. No mixnet
// traffic.
func (c *Client) NextMessageBoxIndex(ctx context.Context, idx *bacap.MessageBoxIndex) (*bacap.MessageBoxIndex, error) {
	if idx == nil {
		return nil, fmt.Errorf("%w: nil index", ErrBadArgument)
	}
	id, err := newQueryID()
	if err != nil {
		return nil, err
	}
	r, err := c.call(ctx, id, &Request{NextMessageBoxIndex: &NextMessageBoxIndex{QueryID: id, MessageBoxIndex: idx}})
	if err != nil {
		return nil, err
	}
	v := r.NextMessageBoxIndexReply
	if v == nil {
		return nil, ErrWrongReply
	}
	if err := thinError(v.ErrorCode); err != nil {
		return nil, err
	}
	if v.NextMessageBoxIndex == nil {
		return nil, fmt.Errorf("%w: NextMessageBoxIndexReply without index", ErrWrongReply)
	}
	return v.NextMessageBoxIndex, nil
}

// CreateCourierEnvelopesFromPayload packs payload into copy-stream
// envelopes for the stream of destWriteCap from destStartIndex on; isStart
// and isLast mark the first and last call of a sequence. It returns the
// envelopes, one per temporary-stream box, and the destination index after
// the payload. No mixnet traffic.
func (c *Client) CreateCourierEnvelopesFromPayload(ctx context.Context, payload []byte, destWriteCap *bacap.WriteCap, destStartIndex *bacap.MessageBoxIndex, isStart, isLast bool) ([][]byte, *bacap.MessageBoxIndex, error) {
	if destWriteCap == nil || destStartIndex == nil {
		return nil, nil, fmt.Errorf("%w: nil destination capability or index", ErrBadArgument)
	}
	id, err := newQueryID()
	if err != nil {
		return nil, nil, err
	}
	r, err := c.call(ctx, id, &Request{CreateCourierEnvelopesFromPayload: &CreateCourierEnvelopesFromPayload{
		QueryID: id, Payload: payload, DestWriteCap: destWriteCap, DestStartIndex: destStartIndex, IsStart: isStart, IsLast: isLast,
	}})
	if err != nil {
		return nil, nil, err
	}
	v := r.CreateCourierEnvelopesFromPayloadReply
	if v == nil {
		return nil, nil, ErrWrongReply
	}
	if err := thinError(v.ErrorCode); err != nil {
		return nil, nil, err
	}
	if v.NextDestIndex == nil {
		return nil, nil, fmt.Errorf("%w: CreateCourierEnvelopesFromPayloadReply without index", ErrWrongReply)
	}
	return v.Envelopes, v.NextDestIndex, nil
}
