//go:build pigeonhole

package pigeonhole

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	mrand "math/rand/v2"
	"sync"
	"time"

	"github.com/katzenpost/hpqc/bacap"
	"github.com/katzenpost/hpqc/voucher"
)

// memNetMaxPlaintext is the box size the in-memory network uses.
const memNetMaxPlaintext = 1500

type memBox struct {
	plaintext []byte
	tombstone bool
}

// memNet is an in-memory Pigeonhole for tests: boxes addressed by their
// real BACAP box IDs, so every party sharing one memNet sees the others'
// writes; a second write to a box is an idempotent no-op, as on the
// network; an empty write is a tombstone.
type memNet struct {
	mu    sync.Mutex
	boxes map[[32]byte]memBox
	// Writes counts box writes, tombstones included.
	Writes int
	// Latency, when set, delays every write and read by between half and
	// one and a half times its value.
	Latency time.Duration
	// Max is the box size; newMemNet sets memNetMaxPlaintext.
	Max int
}

var _ Pigeonhole = (*memNet)(nil)

func newMemNet() *memNet { return &memNet{boxes: make(map[[32]byte]memBox), Max: memNetMaxPlaintext} }

func (n *memNet) delay(ctx context.Context) error {
	if n.Latency <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(n.Latency/2 + time.Duration(mrand.Int64N(int64(n.Latency)+1)))
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (n *memNet) NewStream() (*bacap.WriteCap, *bacap.ReadCap, *bacap.MessageBoxIndex, error) {
	wc, err := bacap.NewWriteCap(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	return wc, wc.ReadCap(), wc.GetMessageBoxIndex(), nil
}

func (n *memNet) Write(ctx context.Context, wc *bacap.WriteCap, idx *bacap.MessageBoxIndex, plaintext []byte) (*bacap.MessageBoxIndex, error) {
	if err := n.delay(ctx); err != nil {
		return nil, err
	}
	if len(plaintext) > n.Max {
		return nil, errors.New("memnet: plaintext larger than a box")
	}
	id, err := wc.DeriveBoxID(idx)
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	n.Writes++
	k := boxKey(id.Bytes())
	// As on the replicas (and katzenpost's phtest): the first data write
	// wins, a tombstone replaces whatever is there.
	if _, ok := n.boxes[k]; !ok || len(plaintext) == 0 {
		n.boxes[k] = memBox{plaintext: bytes.Clone(plaintext), tombstone: len(plaintext) == 0}
	}
	n.mu.Unlock()
	return idx.NextIndex()
}

func (n *memNet) Read(ctx context.Context, rc *bacap.ReadCap, idx *bacap.MessageBoxIndex) ([]byte, *bacap.MessageBoxIndex, error) {
	if err := n.delay(ctx); err != nil {
		return nil, nil, err
	}
	id, err := rc.DeriveBoxID(idx)
	if err != nil {
		return nil, nil, err
	}
	n.mu.Lock()
	b, ok := n.boxes[boxKey(id.Bytes())]
	n.mu.Unlock()
	if !ok {
		return nil, nil, ErrBoxNotFound
	}
	next, err := idx.NextIndex()
	if err != nil {
		return nil, nil, err
	}
	if b.tombstone {
		return nil, next, ErrTombstone
	}
	return bytes.Clone(b.plaintext), next, nil
}

func (n *memNet) MaxPlaintext() int { return n.Max }

func boxKey(b []byte) [32]byte {
	var k [32]byte
	copy(k[:], b)
	return k
}

func (n *memNet) Tombstone(ctx context.Context, wc *bacap.WriteCap, idx *bacap.MessageBoxIndex) error {
	_, err := n.Write(ctx, wc, idx, nil)
	return err
}

// The voucher operations are hpqc/voucher itself, as kpclientd serves them
// (katzenpost client/voucher.go): real cryptography, fresh randomness.

func (n *memNet) VoucherMint(_ context.Context, wc *bacap.WriteCap, displayName string) (*MintResult, error) {
	b, err := wc.MarshalBinary()
	if err != nil {
		return nil, err
	}
	m, err := voucher.VoucherMint(b, displayName, nil)
	if err != nil {
		return nil, err
	}
	vwc, err := bacap.NewWriteCapFromBytes(m.VoucherWriteCap)
	if err != nil {
		return nil, err
	}
	return &MintResult{Voucher: m.Voucher, Payload: m.VoucherPayload, VoucherWriteCap: vwc, SecretKey: m.VoucherSecretKey}, nil
}

func (n *memNet) VoucherDeriveStream(_ context.Context, v []byte) (*bacap.WriteCap, *bacap.ReadCap, error) {
	s, err := voucher.DeriveVoucherStream(v)
	if err != nil {
		return nil, nil, err
	}
	wc, err := bacap.NewWriteCapFromBytes(s.VoucherWriteCap)
	if err != nil {
		return nil, nil, err
	}
	rc, err := bacap.ReadCapFromBytes(s.VoucherReadCap)
	if err != nil {
		return nil, nil, err
	}
	return wc, rc, nil
}

func (n *memNet) VoucherInduct(_ context.Context, v, payload, whoReply []byte) (*InductResult, error) {
	r, err := voucher.VoucherInduct(v, payload, whoReply, nil, nil)
	if err != nil {
		return nil, err
	}
	rc, err := bacap.ReadCapFromBytes(r.MutatedMessageReadCap)
	if err != nil {
		return nil, err
	}
	return &InductResult{MutatedReadCap: rc, SealedReply: r.SealedReply}, nil
}

func (n *memNet) VoucherOpen(_ context.Context, secretKey, sealed []byte, wc *bacap.WriteCap) (*OpenResult, error) {
	b, err := wc.MarshalBinary()
	if err != nil {
		return nil, err
	}
	o, err := voucher.VoucherOpenReply(secretKey, sealed, b)
	if err != nil {
		return nil, err
	}
	mwc, err := bacap.NewWriteCapFromBytes(o.MutatedMessageWriteCap)
	if err != nil {
		return nil, err
	}
	return &OpenResult{WhoReply: o.WhoReply, MutatedWriteCap: mwc}, nil
}

// Plaintexts returns every non-tombstone box's content (tests that look
// for capabilities where they should not be).
func (n *memNet) Plaintexts() [][]byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out [][]byte
	for _, b := range n.boxes {
		if !b.tombstone {
			out = append(out, bytes.Clone(b.plaintext))
		}
	}
	return out
}
