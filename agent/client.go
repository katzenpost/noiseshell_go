package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/unixsock"
)

// ErrNoAgent: the agent socket is absent or nothing listens on it.
var ErrNoAgent = errors.New("agent: no agent socket")

// SocketPath is the agent socket: NOISESH_AUTH_SOCK if set, else
// $XDG_RUNTIME_DIR/noisesh/agent.sock (config.RuntimeDir, which falls back
// to a private $TMPDIR/noisesh-<uid>).
func SocketPath() (string, error) {
	if p := os.Getenv(EnvAuthSock); p != "" {
		return p, nil
	}
	dir, err := config.RuntimeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, SocketName), nil
}

// Client is a connection to the agent. It is safe for concurrent use; each
// request takes the lock, so operations are serialised on one connection.
type Client struct {
	mu   sync.Mutex
	c    *net.UnixConn
	path string
}

// Dial connects to the agent at path. An agent whose process runs as
// another uid is ErrForeignAgent and never used.
func Dial(path string) (*Client, error) {
	c, err := net.DialTimeout("unix", path, dialTimeout)
	if err != nil {
		return nil, ErrNoAgent
	}
	uc := c.(*net.UnixConn)
	if err := checkPeerUID(uc, ownUID()); err != nil {
		uc.Close()
		return nil, err
	}
	return &Client{c: uc, path: path}, nil
}

// Close ends the connection.
func (c *Client) Close() error { return c.c.Close() }

func (c *Client) do(req *request) (*response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := writeMessage(c.c, req); err != nil {
		return nil, err
	}
	var resp response
	if err := readMessage(c.c, &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("%s", resp.Err)
	}
	return &resp, nil
}

// List returns the agent's identities.
func (c *Client) List() ([]IdentityInfo, error) {
	resp, err := c.do(&request{Op: opList})
	if err != nil {
		return nil, err
	}
	return resp.Identities, nil
}

// Add stores a decrypted key with constraints.
func (c *Client) Add(kind, scheme, comment string, private []byte, cons Constraints) error {
	_, err := c.do(&request{Op: opAdd, Kind: kind, Scheme: scheme, Comment: comment, Private: private, Constraints: cons})
	return err
}

// Remove deletes one identity by fingerprint.
func (c *Client) Remove(fingerprint string) error {
	_, err := c.do(&request{Op: opRemove, Fingerprint: fingerprint})
	return err
}

// RemoveAll deletes every identity.
func (c *Client) RemoveAll() error {
	_, err := c.do(&request{Op: opRemoveAll})
	return err
}

// Lock locks the agent with a passphrase.
func (c *Client) Lock(passphrase []byte) error {
	_, err := c.do(&request{Op: opLock, Passphrase: passphrase})
	return err
}

// Unlock unlocks the agent.
func (c *Client) Unlock(passphrase []byte) error {
	_, err := c.do(&request{Op: opUnlock, Passphrase: passphrase})
	return err
}

// dh and decapsulate are used by the StaticKey backends below.
func (c *Client) dh(fp string, peer []byte, dest string, b Binding) ([]byte, error) {
	resp, err := c.do(&request{Op: opDH, Fingerprint: fp, Peer: peer, Dest: dest, Binding: b})
	if err != nil {
		return nil, err
	}
	return resp.Secret, nil
}

func (c *Client) decapsulate(fp string, ct []byte, dest string, b Binding) ([]byte, error) {
	resp, err := c.do(&request{Op: opDecap, Fingerprint: fp, Ciphertext: ct, Dest: dest, Binding: b})
	if err != nil {
		return nil, err
	}
	return resp.Secret, nil
}

// StaticKey returns a noise static key backed by the agent identity with
// the given fingerprint, scheme and public key, binding every operation to
// dest and b (PLAN D4). kind selects a NIKEBackend (noise/XX) or a
// KEMBackend (pqnoise/pqXX).
func (c *Client) StaticKey(info IdentityInfo, dest string, b Binding) Backend {
	base := clientBackend{c: c, fp: info.Fingerprint, scheme: info.Scheme, public: info.Public, dest: dest, binding: b}
	if info.Kind == kindKEM {
		return clientKEM{base}
	}
	return clientNIKE{base}
}

type clientBackend struct {
	c       *Client
	fp      string
	scheme  string
	public  []byte
	dest    string
	binding Binding
}

func (b clientBackend) Scheme() string { return b.scheme }
func (b clientBackend) Public() []byte { return b.public }

type clientNIKE struct{ clientBackend }

func (b clientNIKE) DH(peer []byte) ([]byte, error) {
	return b.c.dh(b.fp, peer, b.dest, b.binding)
}

type clientKEM struct{ clientBackend }

func (b clientKEM) Decapsulate(ct []byte) ([]byte, error) {
	return b.c.decapsulate(b.fp, ct, b.dest, b.binding)
}

// AgentPID is the pid of the agent serving path, from the kernel's
// record of the socket's peer (unixsock.PeerCred), after the same uid
// check as Dial. noisesh-agent -k uses it so that NOISESH_AGENT_PID,
// which may name an unrelated process once the agent is gone, is
// signalled only while it is the agent on the socket.
func AgentPID(path string) (int, error) {
	c, err := net.DialTimeout("unix", path, dialTimeout)
	if err != nil {
		return 0, ErrNoAgent
	}
	defer c.Close()
	uc := c.(*net.UnixConn)
	if err := checkPeerUID(uc, ownUID()); err != nil {
		return 0, err
	}
	cred, err := unixsock.PeerCred(uc)
	if err != nil {
		return 0, err
	}
	return cred.PID, nil
}
