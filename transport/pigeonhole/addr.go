package pigeonhole

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/katzenpost/hpqc/bacap"

	"github.com/katzenpost/noiseshell_go/frame"
)

// ErrAddress is a malformed pigeonhole address.
var ErrAddress = errors.New("pigeonhole: address must be pigeonhole:<base64url rendezvous descriptor>")

// rendezvous is what an address encodes: the write capability of the
// listener's rendezvous stream and the index of its first box.
type rendezvous struct {
	Version  uint32 `cbor:"0,keyasint"`
	WriteCap []byte `cbor:"1,keyasint"`
	First    []byte `cbor:"2,keyasint"`
}

var addrEncoding = base64.RawURLEncoding

// encodeAddr renders a rendezvous as an address string.
func encodeAddr(wc *bacap.WriteCap, first *bacap.MessageBoxIndex) (string, error) {
	wcb, err := wc.MarshalBinary()
	if err != nil {
		return "", err
	}
	fb, err := first.MarshalBinary()
	if err != nil {
		return "", err
	}
	b, err := frame.EncMode.Marshal(&rendezvous{Version: ConnectVersion, WriteCap: wcb, First: fb})
	if err != nil {
		return "", err
	}
	return AddrScheme + addrEncoding.EncodeToString(b), nil
}

// decodeAddr parses an address.
func decodeAddr(addr string) (*bacap.WriteCap, *bacap.MessageBoxIndex, error) {
	s, ok := strings.CutPrefix(addr, AddrScheme)
	if !ok {
		return nil, nil, fmt.Errorf("%w: %q", ErrAddress, addr)
	}
	b, err := addrEncoding.DecodeString(s)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrAddress, err)
	}
	var r rendezvous
	if err := frame.DecMode.Unmarshal(b, &r); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrAddress, err)
	}
	if r.Version != ConnectVersion {
		return nil, nil, fmt.Errorf("%w: version %d", ErrAddress, r.Version)
	}
	wc, err := bacap.NewWriteCapFromBytes(r.WriteCap)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrAddress, err)
	}
	first, err := bacap.NewEmptyMessageBoxIndexFromBytes(r.First)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrAddress, err)
	}
	return wc, first, nil
}

// connectBox is what a dialer appends to the rendezvous stream: the
// capabilities of the connection's two streams. The dialer writes D and
// reads L; the listener the reverse.
type connectBox struct {
	Version   uint32 `cbor:"0,keyasint"`
	DReadCap  []byte `cbor:"1,keyasint"`
	DFirst    []byte `cbor:"2,keyasint"`
	LWriteCap []byte `cbor:"3,keyasint"`
	LFirst    []byte `cbor:"4,keyasint"`
}

// connState is a connection's persisted state: what this side writes and
// what it reads, with the next index of each.
type connState struct {
	WriteCap []byte `cbor:"0,keyasint"`
	WriteIdx []byte `cbor:"1,keyasint"`
	ReadCap  []byte `cbor:"2,keyasint"`
	ReadIdx  []byte `cbor:"3,keyasint"`
}

// listenerState is a listener's persisted state.
type listenerState struct {
	WriteCap []byte `cbor:"0,keyasint"`
	First    []byte `cbor:"1,keyasint"`
	ReadIdx  []byte `cbor:"2,keyasint"`
}

// dialerState is where a dialer last wrote in a rendezvous stream.
type dialerState struct {
	NextIdx []byte `cbor:"0,keyasint"`
}

func marshal(v any) ([]byte, error)   { return frame.EncMode.Marshal(v) }
func unmarshal(b []byte, v any) error { return frame.DecMode.Unmarshal(b, v) }
