//go:build pigeonhole

package pigeonhole

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// StateStore persists the transport's small records: a server's pending
// vouchers and links, a client's links, revocation markers. A key is
// labels joined by keySep ("link:default:alice"); List names the records
// one level below a prefix. Two implementations: FileStore (a directory
// tree of files) and MemStore (tests).
type StateStore interface {
	// Load returns the record under key, or ErrNoState.
	Load(key string) ([]byte, error)
	// Save replaces the record under key atomically.
	Save(key string, data []byte) error
	// Delete removes the record; a missing one is not an error.
	Delete(key string) error
	// List returns the last label of every record directly under prefix,
	// sorted.
	List(prefix string) ([]string, error)
	// Lock takes the exclusive lock named by key, without waiting: it
	// returns ErrLocked when another holder (another process, for
	// FileStore) has it. The returned function releases it.
	Lock(key string) (func(), error)
}

var (
	// ErrNoState: nothing is stored under the key.
	ErrNoState = errors.New("pigeonhole: no saved state")
	// ErrLocked: the lock is held elsewhere.
	ErrLocked = errors.New("pigeonhole: state is locked by another process")
)

// key joins labels into a store key.
func key(parts ...string) string { return strings.Join(parts, keySep) }

// FileStore keeps one file per key under Dir, each label of the key a path
// component: "link:default:alice" is Dir/link/default/alice.cbor. Labels
// are validated (validLabel) before they become keys.
type FileStore struct {
	Dir string
}

func (s *FileStore) path(k string) string {
	return filepath.Join(append([]string{s.Dir}, strings.Split(k, keySep)...)...) + stateSuffix
}

// Load implements StateStore.
func (s *FileStore) Load(k string) ([]byte, error) {
	b, err := os.ReadFile(s.path(k))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoState
	}
	return b, err
}

// Save implements StateStore: write a uniquely named file beside (two
// processes may save at once), fsync, rename over.
func (s *FileStore) Save(k string, data []byte) error {
	p := s.path(k)
	if err := os.MkdirAll(filepath.Dir(p), StateDirMode); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p), filepath.Base(p)+".*"+tempSuffix)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if err := f.Chmod(StateFileMode); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), p); err != nil {
		return err
	}
	ok = true
	return nil
}

// Delete implements StateStore.
func (s *FileStore) Delete(k string) error {
	err := os.Remove(s.path(k))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// List implements StateStore.
func (s *FileStore) List(prefix string) ([]string, error) {
	dir := filepath.Join(append([]string{s.Dir}, strings.Split(prefix, keySep)...)...)
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), stateSuffix)
		if ok && e.Type().IsRegular() && validLabel(name) == nil {
			out = append(out, name)
		}
	}
	return out, nil
}

// Lock implements StateStore with flock(2) on a file beside the record.
func (s *FileStore) Lock(k string) (func(), error) {
	p := strings.TrimSuffix(s.path(k), stateSuffix) + lockSuffix
	if err := os.MkdirAll(filepath.Dir(p), StateDirMode); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, StateFileMode)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}

// MemStore is an in-memory StateStore for tests.
type MemStore struct {
	mu     sync.Mutex
	m      map[string][]byte
	locked map[string]bool
}

// Load implements StateStore.
func (s *MemStore) Load(k string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[k]
	if !ok {
		return nil, ErrNoState
	}
	return append([]byte(nil), b...), nil
}

// Save implements StateStore.
func (s *MemStore) Save(k string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[k] = append([]byte(nil), data...)
	return nil
}

// Delete implements StateStore.
func (s *MemStore) Delete(k string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
	return nil
}

// List implements StateStore.
func (s *MemStore) List(prefix string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k := range s.m {
		if rest, ok := strings.CutPrefix(k, prefix+keySep); ok && !strings.Contains(rest, keySep) {
			out = append(out, rest)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Lock implements StateStore.
func (s *MemStore) Lock(k string) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locked[k] {
		return nil, ErrLocked
	}
	if s.locked == nil {
		s.locked = map[string]bool{}
	}
	s.locked[k] = true
	return func() {
		s.mu.Lock()
		delete(s.locked, k)
		s.mu.Unlock()
	}, nil
}

// Records returns every stored record, by key (tests).
func (s *MemStore) Records() map[string][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string][]byte, len(s.m))
	for k, v := range s.m {
		out[k] = append([]byte(nil), v...)
	}
	return out
}
