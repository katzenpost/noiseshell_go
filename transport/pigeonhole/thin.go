//go:build pigeonhole

package pigeonhole

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"github.com/katzenpost/hpqc/bacap"

	kpconfig "github.com/katzenpost/katzenpost/client/config"
	"github.com/katzenpost/katzenpost/client/thin"
	"github.com/katzenpost/katzenpost/client/thin/transport"
)

// Address prefixes of a kpclientd address; a bare path is a unix socket.
const (
	addrPrefixUnix = "unix:"
	addrPrefixTCP  = "tcp:"
	// seedLength is the seed NewKeypair derives a stream from.
	seedLength = 32
)

// thinBackend is the Pigeonhole a connected katzenpost thin client
// provides, the way katzenpost's pigeonservice/common.NewThinPigeonhole
// does: a write is EncryptWrite then a resend until the courier
// acknowledges; a read is EncryptRead then one resend without the daemon's
// own retry, so the transport polls on its own schedule (readWait).
type thinBackend struct {
	c *thin.ThinClient
}

var _ Pigeonhole = (*thinBackend)(nil)

// dialConfig is the thin client's dial configuration for address (a unix
// socket path, "unix:path" or "tcp:host:port").
func dialConfig(address string) *thin.Config {
	switch {
	case strings.HasPrefix(address, addrPrefixTCP):
		return &thin.Config{Dial: &transport.DialConfig{Tcp: &transport.TcpDialConfig{Address: strings.TrimPrefix(address, addrPrefixTCP)}}}
	default:
		return &thin.Config{Dial: &transport.DialConfig{Unix: &transport.UnixDialConfig{Address: strings.TrimPrefix(address, addrPrefixUnix)}}}
	}
}

// dialThin connects to kpclientd at address and returns the Pigeonhole it
// provides with a close function. The thin client's Dial takes no context,
// so DialTimeout is enforced by closing the client.
func dialThin(address string) (Pigeonhole, func() error, error) {
	c := thin.NewThinClient(dialConfig(address), &kpconfig.Logging{Disable: true, Level: "ERROR"})
	done := make(chan error, 1)
	go func() { done <- c.Dial() }()
	ctx, cancel := context.WithTimeout(context.Background(), DialTimeout)
	defer cancel()
	select {
	case err := <-done:
		if err != nil {
			c.Close()
			return nil, nil, fmt.Errorf("pigeonhole: kpclientd at %s: %w", address, err)
		}
	case <-ctx.Done():
		c.Close()
		<-done
		return nil, nil, fmt.Errorf("pigeonhole: kpclientd at %s: %w", address, ctx.Err())
	}
	if g := c.GetPigeonholeGeometry(); g == nil || g.MaxPlaintextPayloadLength <= boxHeaderSize {
		c.Close()
		return nil, nil, fmt.Errorf("pigeonhole: kpclientd at %s: unusable box geometry %+v", address, g)
	}
	return &thinBackend{c: c}, c.Close, nil
}

func (b *thinBackend) NewStream() (*bacap.WriteCap, *bacap.ReadCap, *bacap.MessageBoxIndex, error) {
	seed := make([]byte, seedLength)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, nil, err
	}
	return b.c.NewKeypair(seed)
}

func (b *thinBackend) Write(ctx context.Context, writeCap *bacap.WriteCap, idx *bacap.MessageBoxIndex, plaintext []byte) (*bacap.MessageBoxIndex, error) {
	ct, desc, envHash, next, err := b.c.EncryptWrite(plaintext, writeCap, idx)
	if err != nil {
		return nil, err
	}
	if _, err := b.c.StartResendingEncryptedMessageWithContext(ctx, nil, writeCap, nil, nil, desc, ct, envHash); err != nil {
		return nil, err
	}
	return next, nil
}

func (b *thinBackend) Read(ctx context.Context, readCap *bacap.ReadCap, idx *bacap.MessageBoxIndex) ([]byte, *bacap.MessageBoxIndex, error) {
	ct, desc, envHash, next, err := b.c.EncryptRead(readCap, idx)
	if err != nil {
		return nil, nil, err
	}
	idxBytes, err := idx.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	res, err := b.readNoRetry(ctx, readCap, idxBytes, desc, ct, envHash)
	switch {
	case errors.Is(err, thin.ErrBoxIDNotFound):
		return nil, nil, ErrBoxNotFound
	case errors.Is(err, thin.ErrTombstone):
		return nil, next, ErrTombstone
	case err != nil:
		return nil, nil, err
	}
	return res.Plaintext, next, nil
}

// readNoRetry is StartResendingEncryptedMessageNoRetry that also stops when
// ctx ends, by cancelling the resend.
func (b *thinBackend) readNoRetry(ctx context.Context, readCap *bacap.ReadCap, idx, desc, ct []byte, envHash *[32]byte) (*thin.StartResendingResult, error) {
	type result struct {
		res *thin.StartResendingResult
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := b.c.StartResendingEncryptedMessageNoRetry(readCap, nil, idx, nil, desc, ct, envHash)
		done <- result{res, err}
	}()
	select {
	case r := <-done:
		return r.res, r.err
	case <-ctx.Done():
		_ = b.c.CancelResendingEncryptedMessage(envHash)
		<-done
		return nil, ctx.Err()
	}
}

func (b *thinBackend) MaxPlaintext() int {
	return b.c.GetPigeonholeGeometry().MaxPlaintextPayloadLength
}

// Tombstone writes the empty plaintext, which EncryptWrite turns into a
// tombstone.
func (b *thinBackend) Tombstone(ctx context.Context, writeCap *bacap.WriteCap, idx *bacap.MessageBoxIndex) error {
	_, err := b.Write(ctx, writeCap, idx, []byte{})
	return err
}

// The voucher requests are local to the daemon (no mixnet traffic) and the
// thin client's calls take no context.

func (b *thinBackend) VoucherMint(_ context.Context, messageWriteCap *bacap.WriteCap, displayName string) (*MintResult, error) {
	wcb, err := messageWriteCap.MarshalBinary()
	if err != nil {
		return nil, err
	}
	r, err := b.c.VoucherMint(wcb, displayName)
	if err != nil {
		return nil, err
	}
	vwc, err := bacap.NewWriteCapFromBytes(r.VoucherWriteCap)
	if err != nil {
		return nil, err
	}
	return &MintResult{Voucher: r.Voucher, Payload: r.VoucherPayload, VoucherWriteCap: vwc, SecretKey: r.VoucherSecretKey}, nil
}

func (b *thinBackend) VoucherDeriveStream(_ context.Context, voucher []byte) (*bacap.WriteCap, *bacap.ReadCap, error) {
	r, err := b.c.VoucherDeriveStream(voucher)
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

func (b *thinBackend) VoucherInduct(_ context.Context, voucher, payload, whoReply []byte) (*InductResult, error) {
	r, err := b.c.VoucherInduct(voucher, payload, whoReply)
	if err != nil {
		return nil, err
	}
	rc, err := bacap.ReadCapFromBytes(r.MutatedMessageReadCap)
	if err != nil {
		return nil, err
	}
	return &InductResult{MutatedReadCap: rc, SealedReply: r.SealedReply}, nil
}

func (b *thinBackend) VoucherOpen(_ context.Context, secretKey, sealedReply []byte, messageWriteCap *bacap.WriteCap) (*OpenResult, error) {
	wcb, err := messageWriteCap.MarshalBinary()
	if err != nil {
		return nil, err
	}
	r, err := b.c.VoucherOpen(secretKey, sealedReply, wcb)
	if err != nil {
		return nil, err
	}
	wc, err := bacap.NewWriteCapFromBytes(r.MutatedMessageWriteCap)
	if err != nil {
		return nil, err
	}
	return &OpenResult{WhoReply: r.WhoReply, MutatedWriteCap: wc}, nil
}
