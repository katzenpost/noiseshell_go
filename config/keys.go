package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pelletier/go-toml/v2"
	"golang.org/x/sys/unix"
)

// KnownHostsFileData is known_hosts.toml: the pinned static key of every
// server this client has accepted (TOFU plus pinning, PLAN section 3.2).
type KnownHostsFileData struct {
	Hosts []KnownHost `toml:"host"`
}

// KnownHost is one [[host]] of known_hosts.toml, keyed by the address as
// dialed (the [[host]] entry's address field, host:port).
type KnownHost struct {
	Address string `toml:"address"`
	// Scheme is the key's canonical hpqc scheme name.
	Scheme string `toml:"scheme"`
	// Key is the public key; base64 in the file.
	Key     Base64 `toml:"key"`
	Comment string `toml:"comment,omitempty"`
}

// AuthorizedFileData is authorized.toml: the public key files whose keys
// may log in as the account whose directory holds it.
type AuthorizedFileData struct {
	Keys []AuthorizedKey `toml:"key"`
}

// AuthorizedKey is one [[key]] of authorized.toml: a public key file
// (hpqc PEM, as noisesh-keygen writes <key>.pub). A relative path is
// relative to the directory of authorized.toml; LoadAuthorized resolves
// it. Keys are files because a post-quantum public key is far too big to
// paste into TOML.
type AuthorizedKey struct {
	File    string `toml:"file"`
	Comment string `toml:"comment,omitempty"`
}

// ErrAuthorizedFile is a [[key]] of authorized.toml without a file.
var ErrAuthorizedFile = errors.New("config: authorized [[key]] needs file")

// Base64 is a byte string stored as standard base64 text in TOML.
type Base64 []byte

// MarshalText implements encoding.TextMarshaler.
func (b Base64) MarshalText() ([]byte, error) {
	return []byte(base64.StdEncoding.EncodeToString(b)), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (b *Base64) UnmarshalText(text []byte) error {
	out, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil {
		return fmt.Errorf("config: key is not base64: %w", err)
	}
	*b = out
	return nil
}

// Lookup returns the entry for address, or nil.
func (k *KnownHostsFileData) Lookup(address string) *KnownHost {
	for i := range k.Hosts {
		if k.Hosts[i].Address == address {
			return &k.Hosts[i]
		}
	}
	return nil
}

// Add records h, replacing an existing entry for the same address.
func (k *KnownHostsFileData) Add(h KnownHost) {
	for i := range k.Hosts {
		if k.Hosts[i].Address == h.Address {
			k.Hosts[i] = h
			return
		}
	}
	k.Hosts = append(k.Hosts, h)
}

// LoadKnownHosts reads path; a missing file is an empty set.
func LoadKnownHosts(path string) (*KnownHostsFileData, error) {
	var k KnownHostsFileData
	if err := loadOptional(path, &k); err != nil {
		return nil, err
	}
	return &k, nil
}

// UpdateKnownHosts loads path, applies fn and saves the result, holding an
// exclusive flock on path+".lock" throughout, so concurrent updates from
// several processes all land. fn's error aborts without saving.
func UpdateKnownHosts(path string, fn func(*KnownHostsFileData) error) error {
	unlock, err := lockFile(path + lockSuffix)
	if err != nil {
		return err
	}
	defer unlock()
	k, err := LoadKnownHosts(path)
	if err != nil {
		return err
	}
	if err := fn(k); err != nil {
		return err
	}
	return saveAtomic(path, k)
}

// lockFile takes an exclusive flock on path, creating it (and its
// directory); the returned func releases it.
func lockFile(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), DirMode); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, PrivateFileMode)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("config: lock %s: %w", path, err)
	}
	return func() {
		unix.Flock(int(f.Fd()), unix.LOCK_UN)
		f.Close()
	}, nil
}

// SaveKnownHosts writes path atomically with PrivateFileMode. Use
// UpdateKnownHosts for a load-modify-save.
func SaveKnownHosts(path string, k *KnownHostsFileData) error {
	return saveAtomic(path, k)
}

// LoadAuthorized reads path; a missing file is an empty set. Relative key
// file paths are resolved against the directory of path.
func LoadAuthorized(path string) (*AuthorizedFileData, error) {
	var a AuthorizedFileData
	if err := loadOptional(path, &a); err != nil {
		return nil, err
	}
	for i, k := range a.Keys {
		if k.File == "" {
			return nil, fmt.Errorf("%w (%s, entry %d)", ErrAuthorizedFile, path, i+1)
		}
		if !filepath.IsAbs(k.File) {
			a.Keys[i].File = filepath.Join(filepath.Dir(path), k.File)
		}
	}
	return &a, nil
}

// SaveAuthorized writes path atomically with PrivateFileMode.
func SaveAuthorized(path string, a *AuthorizedFileData) error {
	return saveAtomic(path, a)
}

func loadOptional(path string, v any) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	return decodeStrict(f, v)
}

// saveAtomic writes a uniquely named file beside path and renames it into
// place, so a crash leaves one complete file and concurrent writers never
// share a temp file.
func saveAtomic(path string, v any) error {
	b, err := toml.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), DirMode); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+tempPattern)
	if err != nil {
		return err
	}
	tmp := f.Name()
	err = f.Chmod(PrivateFileMode)
	if err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}
