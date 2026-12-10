//go:build pigeonhole

package pigeonhole

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/katzenpost/hpqc/bacap"

	"github.com/katzenpost/noiseshell_go/frame"
)

// A link is what a redeemed voucher leaves behind: two Pigeonhole streams,
// one per direction, that one client and the server keep for as long as
// the operator does not revoke it. Connections run over a link one after
// another. Every box carries the number of the connection it belongs to,
// which the client picks (one more than the last) when it dials; a reader
// skips boxes of earlier connections, which is how a new connection starts
// clean whatever the last one left unread, and the server takes a box with
// a higher number as the start of a new connection.

// ErrPeerAhead: the server wrote under a connection number the client has
// not dialed, which a correct server never does.
var ErrPeerAhead = errors.New("pigeonhole: peer wrote for a connection not yet dialed")

// linkState is a link as persisted after every box.
type linkState struct {
	WriteCap []byte `cbor:"0,keyasint"`
	WriteIdx []byte `cbor:"1,keyasint"`
	ReadCap  []byte `cbor:"2,keyasint"`
	ReadIdx  []byte `cbor:"3,keyasint"`
	// Seq is the number of the last connection: dialed (client) or seen
	// (server).
	Seq uint32 `cbor:"4,keyasint"`
}

type link struct {
	t      *Transport
	key    string
	remote string // RemoteAddr of its connections
	// client: this end dials (and numbers) the connections.
	client bool

	writeCap *bacap.WriteCap
	readCap  *bacap.ReadCap

	// readMu and writeMu serialize box operations per direction across
	// the link's successive connections.
	readMu, writeMu sync.Mutex
	// saveMu orders saves: each writes a snapshot taken under it.
	saveMu sync.Mutex

	// mu guards the fields below; it is held only briefly.
	mu       sync.Mutex
	writeIdx *bacap.MessageBoxIndex
	readIdx  *bacap.MessageBoxIndex
	seq      uint32
	// held is a box of a newer connection that the current one read and
	// left (server): the next connection starts with it. readIdx still
	// points at it, so a restart reads it again.
	held *box
	// dead: revoked; saves are dropped.
	dead bool
}

// box is one decoded box and the index after it.
type box struct {
	seq  uint32
	data []byte
	next *bacap.MessageBoxIndex
}

func (t *Transport) newLink(k, remote string, wc *bacap.WriteCap, widx *bacap.MessageBoxIndex, rc *bacap.ReadCap, ridx *bacap.MessageBoxIndex) *link {
	return &link{t: t, key: k, remote: remote, writeCap: wc, writeIdx: widx, readCap: rc, readIdx: ridx}
}

// loadLink reads a link from the store, or ErrNoState.
func (t *Transport) loadLink(k, remote string) (*link, error) {
	b, err := t.store.Load(k)
	if err != nil {
		return nil, err
	}
	var st linkState
	if err := unmarshal(b, &st); err != nil {
		return nil, err
	}
	wc, err := bacap.NewWriteCapFromBytes(st.WriteCap)
	if err != nil {
		return nil, err
	}
	widx, err := bacap.NewEmptyMessageBoxIndexFromBytes(st.WriteIdx)
	if err != nil {
		return nil, err
	}
	rc, err := bacap.ReadCapFromBytes(st.ReadCap)
	if err != nil {
		return nil, err
	}
	ridx, err := bacap.NewEmptyMessageBoxIndexFromBytes(st.ReadIdx)
	if err != nil {
		return nil, err
	}
	l := t.newLink(k, remote, wc, widx, rc, ridx)
	l.seq = st.Seq
	return l, nil
}

// save persists the link; a revoked link is not saved again.
func (l *link) save() error {
	l.saveMu.Lock()
	defer l.saveMu.Unlock()
	l.mu.Lock()
	if l.dead {
		l.mu.Unlock()
		return nil
	}
	var st linkState
	var err error
	st.Seq = l.seq
	if st.WriteCap, err = l.writeCap.MarshalBinary(); err == nil {
		if st.WriteIdx, err = l.writeIdx.MarshalBinary(); err == nil {
			if st.ReadCap, err = l.readCap.MarshalBinary(); err == nil {
				st.ReadIdx, err = l.readIdx.MarshalBinary()
			}
		}
	}
	l.mu.Unlock()
	if err != nil {
		return err
	}
	b, err := marshal(&st)
	if err != nil {
		return err
	}
	return l.t.store.Save(l.key, b)
}

// kill marks a revoked link: nothing of it is saved again.
func (l *link) kill() {
	l.mu.Lock()
	l.dead = true
	l.mu.Unlock()
}

// payload is the data one box carries: the box less its header, and no
// more than the u16 length describes.
func (l *link) payload() int { return min(l.t.ph.MaxPlaintext()-boxHeaderSize, maxBoxData) }

// writeBox writes one box of connection seq at the link's write index.
func (l *link) writeBox(ctx context.Context, seq uint32, data []byte) error {
	b := make([]byte, l.t.ph.MaxPlaintext())
	binary.BigEndian.PutUint32(b, seq)
	binary.BigEndian.PutUint16(b[seqSize:], uint16(len(data)))
	copy(b[boxHeaderSize:], data)
	l.mu.Lock()
	idx := l.writeIdx
	l.mu.Unlock()
	next, err := writeRetry(ctx, l.t.ph, l.writeCap, idx, b)
	if err != nil {
		return err
	}
	l.mu.Lock()
	l.writeIdx = next
	l.mu.Unlock()
	return l.save()
}

// readBox returns the box at the read index without moving past it: the
// held one, or the next written one. Tombstones are skipped.
func (l *link) readBox(ctx context.Context) (*box, error) {
	l.mu.Lock()
	if h := l.held; h != nil {
		l.mu.Unlock()
		return h, nil
	}
	idx := l.readIdx
	l.mu.Unlock()
	for {
		b, next, err := readWait(ctx, l.t.ph, l.readCap, idx, l.t.poll)
		if errors.Is(err, ErrTombstone) {
			if err := l.advance(next); err != nil {
				return nil, err
			}
			idx = next
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(b) < boxHeaderSize {
			return nil, fmt.Errorf("pigeonhole: box of %d bytes", len(b))
		}
		n := int(binary.BigEndian.Uint16(b[seqSize:]))
		if n > len(b)-boxHeaderSize {
			return nil, fmt.Errorf("pigeonhole: box length %d exceeds %d", n, len(b)-boxHeaderSize)
		}
		return &box{seq: binary.BigEndian.Uint32(b), data: b[boxHeaderSize : boxHeaderSize+n], next: next}, nil
	}
}

// advance moves the read index past a box and saves.
func (l *link) advance(next *bacap.MessageBoxIndex) error {
	l.mu.Lock()
	l.readIdx = next
	l.held = nil
	l.mu.Unlock()
	return l.save()
}

// hold leaves b for the next connection.
func (l *link) hold(b *box) {
	l.mu.Lock()
	l.held = b
	l.mu.Unlock()
}

// nextConn waits for the first box of a connection newer than the last
// (server): earlier connections' boxes are skipped.
func (l *link) nextConn(ctx context.Context) (*Conn, error) {
	l.readMu.Lock()
	defer l.readMu.Unlock()
	for {
		b, err := l.readBox(ctx)
		if err != nil {
			return nil, err
		}
		l.mu.Lock()
		newer := b.seq > l.seq
		if newer {
			l.seq = b.seq
		}
		l.mu.Unlock()
		if err := l.advance(b.next); err != nil {
			return nil, err
		}
		if newer {
			c := l.t.newConn(l, b.seq, nil)
			c.rbuf = append(c.rbuf, b.data...)
			return c, nil
		}
	}
}

// dial starts the next connection (client).
func (l *link) dial(release func()) (*Conn, error) {
	l.mu.Lock()
	l.seq++
	seq := l.seq
	l.mu.Unlock()
	if err := l.save(); err != nil {
		return nil, err
	}
	return l.t.newConn(l, seq, release), nil
}

func marshal(v any) ([]byte, error)   { return frame.EncMode.Marshal(v) }
func unmarshal(b []byte, v any) error { return frame.DecMode.Unmarshal(b, v) }
