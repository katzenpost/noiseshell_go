package conn

import (
	"errors"
	"fmt"
	"strings"

	"github.com/katzenpost/noiseshell_go/config"
)

// HostKeyPolicy is what to do with a server key that is not in
// known_hosts: OpenSSH's StrictHostKeyChecking.
type HostKeyPolicy int

const (
	// PolicyAsk calls the Confirmer; without one it behaves as PolicyStrict.
	PolicyAsk HostKeyPolicy = iota
	// PolicyAcceptNew records an unknown key and still refuses a changed one.
	PolicyAcceptNew
	// PolicyStrict ("yes") refuses unknown keys without connecting.
	PolicyStrict
	// PolicyNone ("no") connects to anything and records nothing. A changed
	// key is still refused when the host is known.
	PolicyNone
)

// ErrPolicy is an unknown StrictHostKeyChecking value.
var ErrPolicy = errors.New("conn: StrictHostKeyChecking must be ask, accept-new, yes or no")

// ParsePolicy maps a StrictHostKeyChecking value, case-insensitively.
func ParsePolicy(s string) (HostKeyPolicy, error) {
	switch strings.ToLower(s) {
	case PolicyNameAsk:
		return PolicyAsk, nil
	case PolicyNameAcceptNew:
		return PolicyAcceptNew, nil
	case PolicyNameYes:
		return PolicyStrict, nil
	case PolicyNameNo:
		return PolicyNone, nil
	}
	return 0, fmt.Errorf("%w: got %q", ErrPolicy, s)
}

// String returns OpenSSH's spelling.
func (p HostKeyPolicy) String() string {
	switch p {
	case PolicyAsk:
		return PolicyNameAsk
	case PolicyAcceptNew:
		return PolicyNameAcceptNew
	case PolicyStrict:
		return PolicyNameYes
	case PolicyNone:
		return PolicyNameNo
	}
	return fmt.Sprintf("HostKeyPolicy(%d)", int(p))
}

// KnownHosts is the pinned host key store.
type KnownHosts interface {
	// Lookup returns the entry for the dialed address, or nil.
	Lookup(address string) (*config.KnownHost, error)
	// Add records or replaces the entry for its address.
	Add(h config.KnownHost) error
}

// Confirmer is asked, under PolicyAsk, whether to trust a new host key.
type Confirmer func(address, scheme, fingerprint string) (bool, error)

// FileKnownHosts is the TOML known_hosts implementation. Every call reads
// the file, so concurrent noisesh processes see each other's additions.
type FileKnownHosts struct {
	Path string
}

var _ KnownHosts = (*FileKnownHosts)(nil)

// Lookup implements KnownHosts.
func (f *FileKnownHosts) Lookup(address string) (*config.KnownHost, error) {
	k, err := config.LoadKnownHosts(f.Path)
	if err != nil {
		return nil, err
	}
	return k.Lookup(address), nil
}

// Add implements KnownHosts.
func (f *FileKnownHosts) Add(h config.KnownHost) error {
	k, err := config.LoadKnownHosts(f.Path)
	if err != nil {
		return err
	}
	k.Add(h)
	return config.SaveKnownHosts(f.Path, k)
}

// MemoryKnownHosts is an in-memory store for tests and for callers that
// pin a key explicitly.
type MemoryKnownHosts struct {
	config.KnownHostsFileData
}

var _ KnownHosts = (*MemoryKnownHosts)(nil)

// Lookup implements KnownHosts.
func (m *MemoryKnownHosts) Lookup(address string) (*config.KnownHost, error) {
	return m.KnownHostsFileData.Lookup(address), nil
}

// Add implements KnownHosts.
func (m *MemoryKnownHosts) Add(h config.KnownHost) error {
	m.KnownHostsFileData.Add(h)
	return nil
}
