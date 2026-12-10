package agent

import (
	"context"
	"crypto/rand"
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
// prompt. ctx ends when the store stops waiting for the answer. A nil
// Confirmer means no terminal, so a confirm key is refused.
type Confirmer func(ctx context.Context, dest, fingerprint, op string) (bool, error)

// identity is one stored key.
//
// ops is the per-identity operation lock: an operation holds it shared
// from the moment it is admitted (under Store.mu, while the identity is
// still in the map) until its backend call returns; wipe takes it
// exclusively, so removing a key waits for the operations in flight on it
// and none starts after it leaves the map.
type identity struct {
	info    IdentityInfo
	backend Backend
	raw     []byte // the private material, for zeroing on remove
	cons    Constraints
	added   time.Time
	expiry  time.Time // zero means no lifetime

	ops sync.RWMutex
}

// Store holds decrypted identity keys in memory with ssh-agent's
// constraints. It is safe for concurrent use.
//
// Locking hides the identities and refuses every operation but unlock, as
// ssh-agent's lock does; the decrypted keys stay in memory while locked.
// The lock passphrase is kept only as an Argon2id output (the key file
// KDF and parameters) under a random salt, compared in constant time.
type Store struct {
	mu           sync.Mutex
	ids          map[string]*identity
	locked       bool
	lockSalt     []byte // the lock's random Argon2id salt; nil when unlocked
	lockVerifier []byte // Argon2id(passphrase, lockSalt); nil when unlocked
	unlockFails  int    // failed unlocks since the last good one
	confirm      Confirmer

	// unlockMu serialises unlock attempts so the failure delay cannot be
	// sidestepped by guessing on several connections at once.
	unlockMu       sync.Mutex
	lockKDF        keyfile.KDFParams
	unlockStep     time.Duration
	confirmTimeout time.Duration
}

// NewStore returns an empty store. confirm is consulted for confirm-required
// keys; nil refuses them (no terminal).
func NewStore(confirm Confirmer) *Store {
	return &Store{
		ids:            map[string]*identity{},
		confirm:        confirm,
		lockKDF:        keyfile.DefaultKDF(),
		unlockStep:     UnlockBackoffStep,
		confirmTimeout: ConfirmTimeout,
	}
}

// Add decrypts nothing (the key arrives already decrypted) and stores it
// under its fingerprint with the given constraints, best-effort locking its
// private bytes into RAM. A key already stored under the fingerprint is
// replaced and wiped.
func (s *Store) Add(kind, scheme, comment string, private []byte, cons Constraints) (string, error) {
	// The store works from its own copy, which a backend may alias, so the
	// caller's buffer can be zeroed once Add returns.
	raw := append([]byte(nil), private...)
	mlock(raw)
	k, err := keyfile.FromPrivate(kind, scheme, raw)
	if err != nil {
		zeroRaw(raw)
		return "", fmt.Errorf("%w: %v", ErrBadScheme, err)
	}
	k.Comment = comment
	backend, err := SoftKey(k)
	if err != nil {
		zeroRaw(raw)
		return "", err
	}
	if err := checkHosts(cons.Hosts, kind, backend.Scheme()); err != nil {
		wipe(backend)
		zeroRaw(raw)
		return "", err
	}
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
	old := s.ids[fp]
	s.ids[fp] = id
	s.mu.Unlock()
	if old != nil {
		old.wipe()
	}
	return fp, nil
}

// List returns the stored identities, oldest first, or nothing while
// locked.
func (s *Store) List() []IdentityInfo {
	s.mu.Lock()
	expired := s.reapLocked()
	var out []IdentityInfo
	if !s.locked {
		out = make([]IdentityInfo, 0, len(s.ids))
		for _, id := range s.ids {
			out = append(out, id.info)
		}
	}
	s.mu.Unlock()
	wipeAll(expired)
	return out
}

// Remove deletes one identity and wipes its key once the operations in
// flight on it have finished.
func (s *Store) Remove(fp string) error {
	s.mu.Lock()
	id, ok := s.ids[fp]
	delete(s.ids, fp)
	s.mu.Unlock()
	if !ok {
		return ErrNoKey
	}
	id.wipe()
	return nil
}

// RemoveAll deletes every identity, wiping each key once the operations
// in flight on it have finished.
func (s *Store) RemoveAll() {
	s.mu.Lock()
	all := make([]*identity, 0, len(s.ids))
	for fp, id := range s.ids {
		all = append(all, id)
		delete(s.ids, fp)
	}
	s.mu.Unlock()
	wipeAll(all)
}

// Lock hides the identities and refuses operations until Unlock with the
// same passphrase. The keys stay in memory (ssh-agent semantics).
func (s *Store) Lock(passphrase []byte) error {
	salt := make([]byte, keyfile.SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	verifier, err := keyfile.DeriveKey(passphrase, salt, s.lockKDF)
	if err != nil {
		return err
	}
	mlock(verifier)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locked {
		zeroRaw(verifier)
		return errors.New("agent: already locked")
	}
	s.locked = true
	s.lockSalt, s.lockVerifier = salt, verifier
	return nil
}

// Unlock restores access if the passphrase matches. Attempts are
// serialised, and each failure is answered only after a delay that grows
// by one UnlockBackoffStep per failure since the last good unlock, up to
// MaxUnlockFailures steps, as ssh-agent does.
func (s *Store) Unlock(passphrase []byte) error {
	s.unlockMu.Lock()
	defer s.unlockMu.Unlock()
	s.mu.Lock()
	locked, salt := s.locked, s.lockSalt
	s.mu.Unlock()
	if !locked {
		return errors.New("agent: not locked")
	}
	got, err := keyfile.DeriveKey(passphrase, salt, s.lockKDF)
	if err != nil {
		return err
	}
	defer util.ExplicitBzero(got)
	s.mu.Lock()
	if s.locked && subtle.ConstantTimeCompare(got, s.lockVerifier) == 1 {
		s.locked = false
		zeroRaw(s.lockVerifier)
		s.lockSalt, s.lockVerifier = nil, nil
		s.unlockFails = 0
		s.mu.Unlock()
		return nil
	}
	if s.unlockFails < MaxUnlockFailures {
		s.unlockFails++
	}
	delay := s.failDelayLocked()
	s.mu.Unlock()
	time.Sleep(delay)
	return errors.New("agent: wrong passphrase")
}

// failDelayLocked is the delay before answering a failed unlock. Caller
// holds mu.
func (s *Store) failDelayLocked() time.Duration {
	return time.Duration(min(s.unlockFails, MaxUnlockFailures)) * s.unlockStep
}

// DH performs a NIKE agreement with the named key after the constraint and
// confirm checks.
func (s *Store) DH(fp string, peer []byte, dest string, b Binding) ([]byte, error) {
	id, err := s.use(fp, dest, b, "dh")
	if err != nil {
		return nil, err
	}
	defer id.ops.RUnlock()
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
	defer id.ops.RUnlock()
	kb, ok := id.backend.(KEMBackend)
	if !ok {
		return nil, fmt.Errorf("agent: key %s is not a KEM key", fp)
	}
	return kb.Decapsulate(ct)
}

// use resolves a key for an operation, enforcing lock, lifetime, the
// destination constraint and confirm. The confirm prompt runs without the
// store's mutex; afterwards the checks are repeated, so a key removed,
// replaced, expired or locked away while the prompt was open is refused.
// On success the identity's operation lock is held shared, and the caller
// releases it (id.ops.RUnlock) when its backend call returns.
func (s *Store) use(fp, dest string, b Binding, op string) (*identity, error) {
	id, err := s.admit(fp, nil, dest, b, false)
	if err != nil {
		return nil, err
	}
	if !id.cons.Confirm {
		return id, nil // admit took the operation lock
	}
	if s.confirm == nil {
		return nil, fmt.Errorf("%w: no terminal", ErrConfirm)
	}
	ok, err := s.ask(dest, fp, op)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrConfirm
	}
	return s.admit(fp, id, dest, b, true)
}

// admit checks that fp names a usable identity (the same one as want, if
// want is set) and, unless the identity needs a confirm not yet given,
// takes its operation lock shared before releasing the store's mutex.
func (s *Store) admit(fp string, want *identity, dest string, b Binding, confirmed bool) (*identity, error) {
	s.mu.Lock()
	expired := s.reapLocked()
	id, err := s.checkLocked(fp, want, dest, b)
	if err == nil && (confirmed || !id.cons.Confirm) {
		id.ops.RLock()
	}
	s.mu.Unlock()
	wipeAll(expired)
	return id, err
}

// checkLocked is admit's checks. Caller holds mu.
func (s *Store) checkLocked(fp string, want *identity, dest string, b Binding) (*identity, error) {
	if s.locked {
		return nil, ErrLocked
	}
	id, ok := s.ids[fp]
	if !ok || (want != nil && id != want) {
		return nil, ErrNoKey
	}
	if !allowed(id.cons.Hosts, dest, b.ProtocolHash) {
		return nil, fmt.Errorf("%w: %s", ErrConstraint, dest)
	}
	return id, nil
}

// reapLocked removes expired identities from the map and returns them for
// the caller to wipe after releasing mu. Caller holds mu.
func (s *Store) reapLocked() []*identity {
	var expired []*identity
	now := time.Now()
	for fp, id := range s.ids {
		if !id.expiry.IsZero() && now.After(id.expiry) {
			expired = append(expired, id)
			delete(s.ids, fp)
		}
	}
	return expired
}

// Reap removes expired identities; the server calls it on a timer.
func (s *Store) Reap() {
	s.mu.Lock()
	expired := s.reapLocked()
	s.mu.Unlock()
	wipeAll(expired)
}

// Close wipes every key.
func (s *Store) Close() { s.RemoveAll() }

// wipe zeroes the identity's private material, its copy and the backend's
// own representation, after waiting for the operations in flight on it.
// The identity is already out of the map, so no new operation starts.
func (id *identity) wipe() {
	id.ops.Lock()
	defer id.ops.Unlock()
	if w, ok := id.backend.(Wiper); ok {
		w.Wipe()
	}
	if id.raw != nil {
		zeroRaw(id.raw)
		id.raw = nil
	}
}

func wipeAll(ids []*identity) {
	for _, id := range ids {
		id.wipe()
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

// zeroRaw zeroes and unlocks a private key copy.
func zeroRaw(b []byte) {
	util.ExplicitBzero(b)
	munlock(b)
}

// ask runs the confirm prompt for at most confirmTimeout. The confirmer
// gets a context that ends then, so it can drop a prompt not yet shown
// and end the read of one that is. No store or identity lock is held
// while asking.
func (s *Store) ask(dest, fp, op string) (bool, error) {
	type answer struct {
		ok  bool
		err error
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.confirmTimeout)
	defer cancel()
	ch := make(chan answer, 1)
	go func() {
		ok, err := s.confirm(ctx, dest, fp, op)
		ch <- answer{ok, err}
	}()
	select {
	case a := <-ch:
		if a.err != nil {
			// Its read ended with ctx, or the terminal failed: refused.
			return false, fmt.Errorf("%w: %v", ErrConfirm, a.err)
		}
		return a.ok, nil
	case <-ctx.Done():
		return false, fmt.Errorf("%w: no answer within %v", ErrConfirm, s.confirmTimeout)
	}
}
