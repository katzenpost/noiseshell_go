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
}

var _ Pigeonhole = (*memNet)(nil)

func newMemNet() *memNet { return &memNet{boxes: make(map[[32]byte]memBox)} }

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
	if len(plaintext) > memNetMaxPlaintext {
		return nil, errors.New("memnet: plaintext larger than a box")
	}
	id, err := wc.DeriveBoxID(idx)
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	n.Writes++
	k := boxKey(id.Bytes())
	if _, ok := n.boxes[k]; !ok {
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

func (n *memNet) MaxPlaintext() int { return memNetMaxPlaintext }

func boxKey(b []byte) [32]byte {
	var k [32]byte
	copy(k[:], b)
	return k
}
