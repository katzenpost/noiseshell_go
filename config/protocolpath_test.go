package config

import (
	"errors"
	"path/filepath"
	"testing"
)

// Protocol files live directly in the noisesh home directory, beside
// config.toml: there is no protocols subdirectory.
func TestProtocolPathInHomeDir(t *testing.T) {
	dir := t.TempDir()
	p, err := ProtocolPath(dir, "myserver")
	if err != nil || p != filepath.Join(dir, "myserver.toml") {
		t.Fatalf("%q %v", p, err)
	}
}

// A protocol named after one of the home directory's own files would
// overwrite or be read in place of it.
func TestProtocolPathReservedNames(t *testing.T) {
	for _, name := range []string{"config", "known_hosts", "authorized", "../etc", "a/b", ""} {
		if _, err := ProtocolPath(t.TempDir(), name); !errors.Is(err, ErrProtocolName) {
			t.Errorf("%q: %v, want ErrProtocolName", name, err)
		}
		if _, err := LoadProtocolNamed(t.TempDir(), name); !errors.Is(err, ErrProtocolName) {
			t.Errorf("load %q: %v, want ErrProtocolName", name, err)
		}
	}
}
