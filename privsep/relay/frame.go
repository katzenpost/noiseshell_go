package relay

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"
)

// frameWriter serialises frame writes on one socketpair end.
type frameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// write sends one frame. payload may be nil for open, fin and reset.
func (fw *frameWriter) write(id uint64, flag byte, payload []byte) error {
	if len(payload) > MaxFramePayload {
		return fmt.Errorf("relay: payload %d exceeds %d", len(payload), MaxFramePayload)
	}
	var hdr [headerSize]byte
	binary.BigEndian.PutUint64(hdr[0:8], id)
	hdr[8] = flag
	binary.BigEndian.PutUint32(hdr[9:13], uint32(len(payload)))
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if _, err := fw.w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := fw.w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// readFrame reads one frame from r. An oversize length is a protocol error.
func readFrame(r io.Reader) (id uint64, flag byte, payload []byte, err error) {
	var hdr [headerSize]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	id = binary.BigEndian.Uint64(hdr[0:8])
	flag = hdr[8]
	n := binary.BigEndian.Uint32(hdr[9:13])
	if n > MaxFramePayload {
		return 0, 0, nil, fmt.Errorf("relay: frame payload %d exceeds %d", n, MaxFramePayload)
	}
	if n > 0 {
		payload = make([]byte, n)
		if _, err = io.ReadFull(r, payload); err != nil {
			return 0, 0, nil, err
		}
	}
	return id, flag, payload, nil
}
