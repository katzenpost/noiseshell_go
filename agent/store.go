package agent

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/blake2b"

	"github.com/katzenpost/hpqc/util"

	"github.com/katzenpost/noiseshell_go/keyfile"
)

// Errors of the store.
var (
	// ErrLocked: the agent is locked and refuses everything but unlock.
	ErrLocked = errors.New("agent: locked")
	// ErrNoKey: no identity with the requested fingerprint.
	ErrNoKey = errors.New("agent: no such key")
	// ErrConstraint: a destination constraint forbids this use.
	ErrConstraint = errors.New("agent: key is not allowed for this destination")
	// ErrConfirm: a confirm-required key was used with no terminal to ask
	// on, or the prompt was declined.
	ErrConfirm = errors.New("agent: use not confirmed")
	// ErrBadScheme: an add whose kind or scheme does not resolve.
	ErrBadScheme = errors.New("agent: key kind or scheme is unknown")
)

// Confirmer asks, on the agent's controlling terminal, whether a
// confirm-required key may be used; dest, fingerprint and op fill the
// prompt. A nil Confirmer means no terminal, so a confirm key is refused.
type Confirmer func(dest, fingerprint, op string) (bool, error)

// identity is one stored key.
type identity struct {
	info    IdentityInfo
	backend Backend
	raw     []byte // the private material, for zeroing on remove
	cons    Constraints
	added   time.Time
	expiry  time.Time // zero means no lifetime
}

// Store holds decrypted identity keys in memory with ssh-agent's
// constraints. It is safe for concurrent use.
type Store struct {
	mu       sync.Mutex
	ids      map[string]*identity
	locked   bool
	lockHash [32]byte // BLAKE2b-256 of the lock passphrase
	confirm  Confirmer
}

// NewStore returns an empty store. confirm is consulted for confirm-required
// keys; nil refuses them (no terminal).
func NewStore(confirm Confirmer) *Store {
	return &Store{ids: map[string]*identity{}, confirm: confirm}
}

// Add decrypts nothing (the key arrives already decrypted) and stores it
// under its fingerprint with the given constraints, best-effort locking its
// private bytes into RAM.
func (s *Store) Add(kind, scheme, comment string, private []byte, cons Constraints) (string, error) {
	k, err := keyfile.FromPrivate(kind, scheme, private)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBadScheme, err)
	}
	k.Comment = comment
	backend, err := SoftKey(k)
	if err != nil {
		return "", err
	}
	raw := append([]byte(nil), private...)
	mlock(raw)
	fp := keyfile.Fingerprint(backend.Scheme(), backend.Public())
	id := &identity{
		info:    IdentityInfo{Fingerprint: fp, Scheme: backend.Scheme(), Kind: kind, Comment: comment, Public: backend.Public()},
		backend: backend,
		raw:     raw,
		cons:    cons,
		added:   time.Now(),
	}
	if cons.LifetimeSeconds > 0 {
		id.expiry = id.added.Add(time.Duration(cons.LifetimeSeconds) * time.Second)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.ids[fp]; old != nil {
		old.zero()
	}
	s.ids[fp] = id
	return fp, nil
}

// List returns the stored identities, oldest first, or nothing while
// locked.
func (s *Store) List() []IdentityInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reapLocked()
	if s.locked {
		return nil
	}
	out := make([]IdentityInfo, 0, len(s.ids))
	for _, id := range s.ids {
		out = append(out, id.info)
	}
	return out
}

// Remove deletes one identity, zeroing its key.
func (s *Store) Remove(fp string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.ids[fp]
	if !ok {
		return ErrNoKey
	}
	id.zero()
	delete(s.ids, fp)
	return nil
}

// RemoveAll deletes every identity, zeroing each key.
func (s *Store) RemoveAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for fp, id := range s.ids {
		id.zero()
		delete(s.ids, fp)
	}
}

// Lock hides the identities and refuses operations until Unlock with the
// same passphrase.
func (s *Store) Lock(passphrase []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locked {
		return errors.New("agent: already locked")
	}
	s.locked = true
	s.lockHash = blake2b.Sum256(passphrase)
	return nil
}

// Unlock restores access if the passphrase matches.
func (s *Store) Unlock(passphrase []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.locked {
		return errors.New("agent: not locked")
	}
	h := blake2b.Sum256(passphrase)
	if subtle.ConstantTimeCompare(h[:], s.lockHash[:]) != 1 {
		return errors.New("agent: wrong passphrase")
	}
	s.locked = false
	util.ExplicitBzero(s.lockHash[:])
	return nil
}

// DH performs a NIKE agreement with the named key after the constraint and
// confirm checks.
func (s *Store) DH(fp string, peer []byte, dest string, b Binding) ([]byte, error) {
	id, err := s.use(fp, dest, b, "dh")
	if err != nil {
		return nil, err
	}
	nb, ok := id.backend.(NIKEBackend)
	if !ok {
		return nil, fmt.Errorf("agent: key %s is not a NIKE key", fp)
	}
	return nb.DH(peer)
}

// Decapsulate performs a KEM decapsulation with the named key after the
// constraint and confirm checks.
func (s *Store) Decapsulate(fp string, ct []byte, dest string, b Binding) ([]byte, error) {
	id, err := s.use(fp, dest, b, "decapsulate")
	if err != nil {
		return nil, err
	}
	kb, ok := id.backend.(KEMBackend)
	if !ok {
		return nil, fmt.Errorf("agent: key %s is not a KEM key", fp)
	}
	return kb.Decapsulate(ct)
}

// use resolves a key for an operation, enforcing lock, lifetime, the
// destination constraint and confirm.
func (s *Store) use(fp, dest string, b Binding, op string) (*identity, error) {
	s.mu.Lock()
	s.reapLocked()
	if s.locked {
		s.mu.Unlock()
		return nil, ErrLocked
	}
	id, ok := s.ids[fp]
	if !ok {
		s.mu.Unlock()
		return nil, ErrNoKey
	}
	if !allowed(id.cons.Hosts, dest, b.ProtocolHash) {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrConstraint, dest)
	}
	confirm := id.cons.Confirm
	confirmer := s.confirm
	s.mu.Unlock()
	if confirm {
		if confirmer == nil {
			return nil, fmt.Errorf("%w: no terminal", ErrConfirm)
		}
		ok, err := confirmer(dest, fp, op)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, ErrConfirm
		}
	}
	return id, nil
}

// reapLocked removes expired identities. Caller holds mu.
func (s *Store) reapLocked() {
	now := time.Now()
	for fp, id := range s.ids {
		if !id.expiry.IsZero() && now.After(id.expiry) {
			id.zero()
			delete(s.ids, fp)
		}
	}
}

// Reap removes expired identities; the server calls it on a timer.
func (s *Store) Reap() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reapLocked()
}

// Close zeroes every key.
func (s *Store) Close() { s.RemoveAll() }

func (id *identity) zero() {
	if id.raw != nil {
		util.ExplicitBzero(id.raw)
		munlock(id.raw)
		id.raw = nil
	}
}

// allowed reports whether dest (a host:port) or the protocol hash matches
// one of the constraint hosts; an empty list allows everything.
func allowed(hosts []string, dest string, protocolHash []byte) bool {
	if len(hosts) == 0 {
		return true
	}
	for _, h := range hosts {
		if h == dest {
			return true
		}
		// A protocol-string constraint: its BLAKE2b-256 is the binding's
		// protocol hash (the prologue's first half).
		if len(protocolHash) > 0 {
			ph := blake2b.Sum256([]byte(h))
			if subtle.ConstantTimeCompare(ph[:], protocolHash) == 1 {
				return true
			}
		}
	}
	return false
}

// bindingString renders a binding for the agent's log.
func bindingString(b Binding) string {
	return fmt.Sprintf("proto=%s peer=%s", hex.EncodeToString(b.ProtocolHash), shortHex(b.PeerStatic))
}

func shortHex(b []byte) string {
	s := hex.EncodeToString(b)
	if len(s) > 16 {
		s = s[:16]
	}
	return s
}
