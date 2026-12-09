package nativemux

import (
	"fmt"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/transport"
)

var batchDecMode = mustBatchDecMode()

func mustBatchDecMode() cbor.DecMode {
	dm, err := cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		TagsMd:           cbor.TagsForbidden,
		MaxArrayElements: MaxFramesPerRecord,
		MaxNestedLevels:  8,
		UTF8:             cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}

func encodeBatch(items [][]byte) []byte {
	n := len(items)
	size := 0
	for _, it := range items {
		size += len(it)
	}
	out := make([]byte, 0, arrayHeaderMax+size)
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

func decodeBatch(b []byte) ([]frame.Frame, error) {
	var items []cbor.RawMessage
	if err := batchDecMode.Unmarshal(b, &items); err != nil {
		return nil, fmt.Errorf("%w: record batch: %v", mux.ErrProtocol, err)
	}
	frames := make([]frame.Frame, 0, len(items))
	for _, it := range items {
		f, err := frame.Unmarshal(it)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", mux.ErrProtocol, err)
		}
		frames = append(frames, f)
	}
	return frames, nil
}

// recordWriter serialises record writes on one stream and owns its send
// cipher state, including the rekey budgets.
type recordWriter struct {
	mu            sync.Mutex
	w             interface{ Write([]byte) (int, error) }
	cs            *noise.CipherState
	sent          int
	lastRekey     time.Time
	rekeyInterval time.Duration
	closed        bool // reset was called; the cipher state is gone
}

func newRecordWriter(w interface{ Write([]byte) (int, error) }, cs *noise.CipherState, interval time.Duration) *recordWriter {
	return &recordWriter{w: w, cs: cs, lastRekey: time.Now(), rekeyInterval: interval}
}

// send encrypts frames as one record and writes it, appending a rekey
// frame and rekeying when a budget is spent.
func (rw *recordWriter) send(frames ...frame.Frame) error {
	items := make([][]byte, 0, len(frames)+1)
	size := arrayHeaderMax
	for _, f := range frames {
		b, err := frame.Marshal(f)
		if err != nil {
			return err
		}
		items = append(items, b)
		size += len(b)
	}
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if rw.closed {
		return mux.ErrClosed
	}
	rw.sent += size
	rekey := false
	if rw.sent >= RekeyAfterBytes || time.Since(rw.lastRekey) >= rw.rekeyInterval {
		b, err := frame.Marshal(&frame.Rekey{})
		if err != nil {
			return err
		}
		if size+len(b) <= MaxRecordPlaintext {
			items = append(items, b)
			rekey = true
		}
	}
	ct, err := rw.cs.Encrypt(nil, nil, encodeBatch(items))
	if err != nil {
		return err
	}
	if err := noise.WriteRecord(rw.w, ct); err != nil {
		return err
	}
	if rekey {
		rw.sent = 0
		rw.lastRekey = time.Now()
		return rw.cs.Rekey()
	}
	return nil
}

func (rw *recordWriter) reset() {
	rw.mu.Lock()
	if !rw.closed {
		rw.closed = true
		rw.cs.Reset()
	}
	rw.mu.Unlock()
}

// recordReader reads and decrypts one stream's records; it is used by a
// single goroutine.
type recordReader struct {
	r  interface{ Read([]byte) (int, error) }
	cs *noise.CipherState
}

// next returns the frames of the next record, rekeying the receive state
// after a record that ends with rekey.
func (rr *recordReader) next() ([]frame.Frame, error) {
	ct, err := noise.ReadRecord(rr.r)
	if err != nil {
		return nil, err
	}
	pt, err := rr.cs.Decrypt(nil, nil, ct)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", mux.ErrProtocol, err)
	}
	frames, err := decodeBatch(pt)
	if err != nil {
		return nil, err
	}
	if n := len(frames); n > 0 {
		if _, ok := frames[n-1].(*frame.Rekey); ok {
			frames = frames[:n-1]
			if err := rr.cs.Rekey(); err != nil {
				return nil, err
			}
		}
	}
	return frames, nil
}

// streamCiphers derives both directions for a stream.
func streamCiphers(sess *noise.Session, id uint64) (send, recv *noise.CipherState, err error) {
	if send, err = noise.StreamCipher(sess, id, noise.Send); err != nil {
		return nil, nil, err
	}
	if recv, err = noise.StreamCipher(sess, id, noise.Recv); err != nil {
		send.Reset()
		return nil, nil, err
	}
	return send, recv, nil
}

// streamID is the uint32 channel id of a transport stream.
func streamID(s transport.Stream) (uint32, error) {
	id := s.ID()
	if id > uint64(^uint32(0)) {
		return 0, fmt.Errorf("%w: stream id %d exceeds 32 bits", mux.ErrProtocol, id)
	}
	return uint32(id), nil
}
