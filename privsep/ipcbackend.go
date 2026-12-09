package privsep

import (
	"errors"
	"fmt"
	"sync"

	"github.com/katzenpost/noiseshell_go/privsep/ipc"
)

// ipcBackend is the transport role's view of the host static key: an
// agent.NIKEBackend or agent.KEMBackend whose operations are requests to
// the key process. It never holds key bytes, only the public key and the
// key process's socket (PLAN section 4). The two concrete types below
// satisfy the two agent interfaces the noise package type-asserts.
type ipcBackend struct {
	conn   *ipc.Conn
	mu     sync.Mutex // one static operation at a time on the shared link
	scheme string
	public []byte
}

// errBackend is a crypto failure the key process reported, distinct from a
// link failure; the noise package reports a backend error as such and not
// as a protocol mismatch.
var errBackend = errors.New("privsep: key operation failed")

func (b *ipcBackend) Scheme() string { return b.scheme }
func (b *ipcBackend) Public() []byte { return b.public }

func (b *ipcBackend) op(t ipc.Type, body any) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var res KeyResult
	if _, err := b.conn.Request(t, body, tKeyResult, &res); err != nil {
		return nil, err
	}
	if !res.OK {
		return nil, fmt.Errorf("%w: %s", errBackend, res.Err)
	}
	return res.Secret, nil
}

// nikeIPCBackend is the agent.NIKEBackend over the key process.
type nikeIPCBackend struct{ *ipcBackend }

func (b nikeIPCBackend) DH(peer []byte) ([]byte, error) {
	return b.op(tKeyDH, KeyDH{Peer: peer})
}

// kemIPCBackend is the agent.KEMBackend over the key process.
type kemIPCBackend struct{ *ipcBackend }

func (b kemIPCBackend) Decapsulate(ct []byte) ([]byte, error) {
	return b.op(tKeyDecap, KeyDecap{Ciphertext: ct})
}
