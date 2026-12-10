//go:build pigeonhole

package pigeonhole

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/katzenpost/hpqc/bacap"

	"github.com/katzenpost/noiseshell_go/thinclient"
)

// thinBackend is the Pigeonhole a connected thin client provides, the way
// katzenpost's pigeonservice/common.NewThinPigeonhole does: a write is
// EncryptWrite then a resend until the courier acknowledges; a read is
// EncryptRead then one resend without the daemon's own retry, so the
// transport polls on its own schedule (readWait).
type thinBackend struct {
	c *thinclient.Client
}

var _ Pigeonhole = (*thinBackend)(nil)

// dialThin connects to kpclientd at address (a unix socket path, or
// "tcp:host:port") and returns the Pigeonhole it provides with a close
// function.
func dialThin(address string) (Pigeonhole, func() error, error) {
	ctx, cancel := context.WithTimeout(context.Background(), DialTimeout)
	defer cancel()
	c, err := thinclient.Dial(ctx, address)
	if err != nil {
		return nil, nil, fmt.Errorf("pigeonhole: kpclientd at %s: %w", address, err)
	}
	if g := c.PigeonholeGeometry(); g == nil || g.MaxPlaintextPayloadLength <= boxHeaderSize {
		c.Close()
		return nil, nil, fmt.Errorf("pigeonhole: kpclientd at %s: unusable box geometry %+v", address, g)
	}
	return &thinBackend{c: c}, c.Close, nil
}

func (b *thinBackend) NewStream() (*bacap.WriteCap, *bacap.ReadCap, *bacap.MessageBoxIndex, error) {
	seed := make([]byte, thinclient.SeedLength)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), LocalRequestTimeout)
	defer cancel()
	return b.c.NewKeypair(ctx, seed)
}

func (b *thinBackend) Write(ctx context.Context, writeCap *bacap.WriteCap, idx *bacap.MessageBoxIndex, plaintext []byte) (*bacap.MessageBoxIndex, error) {
	env, err := b.c.EncryptWrite(ctx, plaintext, writeCap, idx)
	if err != nil {
		return nil, err
	}
	if _, err := b.c.StartResendingEncryptedMessage(ctx, nil, writeCap, nil, env, thinclient.ResendOptions{}); err != nil {
		return nil, err
	}
	return env.NextMessageBoxIndex, nil
}

func (b *thinBackend) Read(ctx context.Context, readCap *bacap.ReadCap, idx *bacap.MessageBoxIndex) ([]byte, *bacap.MessageBoxIndex, error) {
	env, err := b.c.EncryptRead(ctx, readCap, idx)
	if err != nil {
		return nil, nil, err
	}
	res, err := b.c.StartResendingEncryptedMessage(ctx, readCap, nil, idx, env, thinclient.ResendOptions{NoRetryOnBoxIDNotFound: true})
	switch {
	case errors.Is(err, thinclient.ErrBoxIDNotFound):
		return nil, nil, ErrBoxNotFound
	case errors.Is(err, thinclient.ErrTombstone):
		return nil, env.NextMessageBoxIndex, ErrTombstone
	case err != nil:
		return nil, nil, err
	}
	return res.Plaintext, env.NextMessageBoxIndex, nil
}

func (b *thinBackend) MaxPlaintext() int {
	return b.c.PigeonholeGeometry().MaxPlaintextPayloadLength
}

// Tombstone writes the empty plaintext, which EncryptWrite turns into a
// tombstone.
func (b *thinBackend) Tombstone(ctx context.Context, writeCap *bacap.WriteCap, idx *bacap.MessageBoxIndex) error {
	_, err := b.Write(ctx, writeCap, idx, []byte{})
	return err
}

// local bounds a request the daemon answers without mixnet traffic.
func local(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, LocalRequestTimeout)
}

func (b *thinBackend) VoucherMint(ctx context.Context, messageWriteCap *bacap.WriteCap, displayName string) (*MintResult, error) {
	ctx, cancel := local(ctx)
	defer cancel()
	wcb, err := messageWriteCap.MarshalBinary()
	if err != nil {
		return nil, err
	}
	r, err := b.c.VoucherMint(ctx, wcb, displayName, thinclient.VoucherFormDefault)
	if err != nil {
		return nil, err
	}
	vwc, err := bacap.NewWriteCapFromBytes(r.VoucherWriteCap)
	if err != nil {
		return nil, err
	}
	return &MintResult{Voucher: r.Voucher, Payload: r.VoucherPayload, VoucherWriteCap: vwc, SecretKey: r.VoucherSecretKey}, nil
}

func (b *thinBackend) VoucherDeriveStream(ctx context.Context, voucher []byte) (*bacap.WriteCap, *bacap.ReadCap, error) {
	ctx, cancel := local(ctx)
	defer cancel()
	r, err := b.c.VoucherDeriveStream(ctx, voucher)
	if err != nil {
		return nil, nil, err
	}
	wc, err := bacap.NewWriteCapFromBytes(r.VoucherWriteCap)
	if err != nil {
		return nil, nil, err
	}
	rc, err := bacap.ReadCapFromBytes(r.VoucherReadCap)
	if err != nil {
		return nil, nil, err
	}
	return wc, rc, nil
}

func (b *thinBackend) VoucherInduct(ctx context.Context, voucher, payload, whoReply []byte) (*InductResult, error) {
	ctx, cancel := local(ctx)
	defer cancel()
	r, err := b.c.VoucherInduct(ctx, voucher, payload, whoReply)
	if err != nil {
		return nil, err
	}
	rc, err := bacap.ReadCapFromBytes(r.MutatedMessageReadCap)
	if err != nil {
		return nil, err
	}
	return &InductResult{MutatedReadCap: rc, SealedReply: r.SealedReply}, nil
}

func (b *thinBackend) VoucherOpen(ctx context.Context, secretKey, sealedReply []byte, messageWriteCap *bacap.WriteCap) (*OpenResult, error) {
	ctx, cancel := local(ctx)
	defer cancel()
	wcb, err := messageWriteCap.MarshalBinary()
	if err != nil {
		return nil, err
	}
	r, err := b.c.VoucherOpen(ctx, secretKey, sealedReply, wcb)
	if err != nil {
		return nil, err
	}
	wc, err := bacap.NewWriteCapFromBytes(r.MutatedMessageWriteCap)
	if err != nil {
		return nil, err
	}
	return &OpenResult{WhoReply: r.WhoReply, MutatedWriteCap: wc}, nil
}
