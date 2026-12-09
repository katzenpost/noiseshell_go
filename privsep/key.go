package privsep

import (
	"fmt"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/noise"
)

// Key is the key-holder role: it owns the host's static private key and
// performs the static handshake operations. Nothing else in the server
// touches the private key; Transport sees only the agent.Backend.
type Key struct {
	backend agent.Backend
	header  keyfile.Header
}

// LoadKey reads an unencrypted (empty passphrase) key file. A host key
// with a passphrase cannot be used by a daemon that has no one to ask.
func LoadKey(path string) (*Key, error) {
	f, err := keyfile.Load(path)
	if err != nil {
		return nil, err
	}
	k, err := keyfile.Decrypt(f, nil)
	if err != nil {
		return nil, fmt.Errorf("privsep: host key %s: %w (host keys must have an empty passphrase)", path, err)
	}
	b, err := agent.SoftKey(k)
	if err != nil {
		return nil, err
	}
	return &Key{backend: b, header: f.Header}, nil
}

// Static is the handshake's view of the key.
func (k *Key) Static() noise.StaticKey { return k.backend }

// Scheme is the key's hpqc scheme name.
func (k *Key) Scheme() string { return k.backend.Scheme() }

// Public is the host public key.
func (k *Key) Public() []byte { return k.backend.Public() }

// Fingerprint is the host key fingerprint.
func (k *Key) Fingerprint() string { return keyfile.Fingerprint(k.Scheme(), k.Public()) }
