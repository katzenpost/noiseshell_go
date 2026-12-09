package pigeonhole

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// StateStore persists the transport's small state records: a listener's
// rendezvous capability and read index, a dialer's position in a
// rendezvous stream, a connection's capabilities and indices. Two
// implementations: FileStore (a directory of files) and MemStore (tests).
type StateStore interface {
	// Load returns the record under key, or ErrNoState.
	Load(key string) ([]byte, error)
	// Save replaces the record under key atomically.
	Save(key string, data []byte) error
	// Delete removes the record; a missing one is not an error.
	Delete(key string) error
}

// ErrNoState: nothing is stored under the key.
var ErrNoState = errors.New("pigeonhole: no saved state")

// FileStore keeps one file per key under Dir.
type FileStore struct {
	Dir string
}

// path maps a key to a file name; keys are our own, with ':' as the only
// non-filename character.
func (s *FileStore) path(key string) string {
	return filepath.Join(s.Dir, strings.ReplaceAll(key, ":", "_")+stateSuffix)
}

// Load implements StateStore.
func (s *FileStore) Load(key string) ([]byte, error) {
	b, err := os.ReadFile(s.path(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoState
	}
	return b, err
}

// Save implements StateStore: write beside, fsync, rename.
func (s *FileStore) Save(key string, data []byte) error {
	if err := os.MkdirAll(s.Dir, StateDirMode); err != nil {
		return err
	}
	p := s.path(key)
	f, err := os.OpenFile(p+tempSuffix, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, StateFileMode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(p+tempSuffix, p)
}

// Delete implements StateStore.
func (s *FileStore) Delete(key string) error {
	err := os.Remove(s.path(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// MemStore is an in-memory StateStore for tests.
type MemStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

// Load implements StateStore.
func (s *MemStore) Load(key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[key]
	if !ok {
		return nil, ErrNoState
	}
	return append([]byte(nil), b...), nil
}

// Save implements StateStore.
func (s *MemStore) Save(key string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[key] = append([]byte(nil), data...)
	return nil
}

// Delete implements StateStore.
func (s *MemStore) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
	return nil
}

// Keys lists the stored keys (tests).
func (s *MemStore) Keys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k := range s.m {
		out = append(out, k)
	}
	return out
}
