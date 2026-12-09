package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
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

// AuthorizedFileData is authorized.toml: the static keys allowed to log in
// as the user whose config directory holds it.
type AuthorizedFileData struct {
	Keys []AuthorizedKey `toml:"key"`
}

// AuthorizedKey is one [[key]] of authorized.toml.
type AuthorizedKey struct {
	Scheme  string `toml:"scheme"`
	Key     Base64 `toml:"key"`
	Comment string `toml:"comment,omitempty"`
}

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

// Authorized reports whether (scheme, key) is listed. Scheme names compare
// case-insensitively, as hpqc's registries do.
func (a *AuthorizedFileData) Authorized(scheme string, key []byte) bool {
	for _, k := range a.Keys {
		if strings.EqualFold(k.Scheme, scheme) && string(k.Key) == string(key) {
			return true
		}
	}
	return false
}

// LoadKnownHosts reads path; a missing file is an empty set.
func LoadKnownHosts(path string) (*KnownHostsFileData, error) {
	var k KnownHostsFileData
	if err := loadOptional(path, &k); err != nil {
		return nil, err
	}
	return &k, nil
}

// SaveKnownHosts writes path atomically with PrivateFileMode.
func SaveKnownHosts(path string, k *KnownHostsFileData) error {
	return saveAtomic(path, k)
}

// LoadAuthorized reads path; a missing file is an empty set.
func LoadAuthorized(path string) (*AuthorizedFileData, error) {
	var a AuthorizedFileData
	if err := loadOptional(path, &a); err != nil {
		return nil, err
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

// saveAtomic writes beside path and renames into place, so a crash leaves
// one complete file.
func saveAtomic(path string, v any) error {
	b, err := toml.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), DirMode); err != nil {
		return err
	}
	tmp := path + tempSuffix
	if err := os.WriteFile(tmp, b, PrivateFileMode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
