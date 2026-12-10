package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/pelletier/go-toml/v2"
)

// decodeStrict decodes TOML into v, rejecting unknown keys with a message
// that carries line numbers.
func decodeStrict(r io.Reader, v any) error {
	err := toml.NewDecoder(r).DisallowUnknownFields().Decode(v)
	var strict *toml.StrictMissingError
	if errors.As(err, &strict) {
		return fmt.Errorf("config: unknown keys:\n%s", strict.String())
	}
	var dec *toml.DecodeError
	if errors.As(err, &dec) {
		return fmt.Errorf("config: %s:\n%s", dec.Error(), dec.String())
	}
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// DecodeClient decodes config.toml.
func DecodeClient(r io.Reader) (*Client, error) {
	var c Client
	if err := decodeStrict(r, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// DecodeServer decodes noiseshd.toml and validates it.
func DecodeServer(r io.Reader) (*Server, error) {
	var s Server
	if err := decodeStrict(r, &s); err != nil {
		return nil, err
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// DecodeProtocol decodes one protocol file and validates the instance.
func DecodeProtocol(r io.Reader) (*ProtocolFile, error) {
	var p ProtocolFile
	if err := decodeStrict(r, &p); err != nil {
		return nil, err
	}
	if err := p.Protocol.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// LoadServer reads and decodes the file at path.
func LoadServer(path string) (*Server, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s, err := DecodeServer(f)
	if err != nil {
		return nil, err
	}
	// A relative protocol path is relative to this file, not to the
	// working directory.
	for i, l := range s.Listeners {
		if !filepath.IsAbs(l.Protocol) {
			s.Listeners[i].Protocol = filepath.Join(filepath.Dir(path), l.Protocol)
		}
	}
	return s, nil
}

// LoadClient reads and decodes the file at path.
func LoadClient(path string) (*Client, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return DecodeClient(f)
}

// ConfigDir returns $XDG_CONFIG_HOME/noisesh (default ~/.config/noisesh).
func ConfigDir() (string, error) {
	return xdgDir(envConfigHome, fallbackConfigHome)
}

// DataDir returns $XDG_DATA_HOME/noisesh (default ~/.local/share/noisesh).
func DataDir() (string, error) {
	return xdgDir(envDataHome, fallbackDataHome)
}

// RuntimeDir returns $XDG_RUNTIME_DIR/noisesh. The XDG spec gives no
// fallback for the runtime directory, so an unset variable is an error.
func RuntimeDir() (string, error) {
	base := os.Getenv(envRuntimeDir)
	if base == "" {
		return "", fmt.Errorf("config: %s is not set", envRuntimeDir)
	}
	return filepath.Join(base, AppDir), nil
}

func xdgDir(env, fallback string) (string, error) {
	if base := os.Getenv(env); base != "" {
		return filepath.Join(base, AppDir), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("config: %s unset and no home directory: %w", env, err)
	}
	return filepath.Join(home, fallback, AppDir), nil
}

// ErrUserName is an account name that cannot name a file.
var ErrUserName = errors.New("config: account name is not a plain file name")

// SystemAuthorizedPath is the operator's authorized file for an account:
// /etc/noisesh/authorized.d/<user>.toml. The name must be a plain file
// name.
func SystemAuthorizedPath(user string) (string, error) {
	if user == "" || user != filepath.Base(user) || user[0] == '.' {
		return "", fmt.Errorf("%w: %q", ErrUserName, user)
	}
	return filepath.Join(SystemConfigDir, AuthorizedDir, user+ProtocolFileSuffix), nil
}

// UserAuthorizedPath is an account's own authorized file, at the XDG
// default under its home directory: <home>/.config/noisesh/authorized.toml.
// A server cannot see the user's environment, so nothing else is honoured.
func UserAuthorizedPath(home string) string {
	return filepath.Join(home, fallbackConfigHome, AppDir, AuthorizedFile)
}
