package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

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

// Dir returns the noisesh home directory: $NOISESH_HOME, or ~/.noisesh.
func Dir() (string, error) {
	if d := os.Getenv(EnvHome); d != "" {
		return d, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("config: %s unset and no home directory: %w", EnvHome, err)
	}
	return filepath.Join(home, HomeDirName), nil
}

// ErrRuntimeDir is a fallback runtime directory that is not a private
// directory of this user: it may have been planted by someone else.
var ErrRuntimeDir = errors.New("config: runtime directory is not private")

// RuntimeDir returns $XDG_RUNTIME_DIR/noisesh. Without XDG_RUNTIME_DIR
// (FreeBSD and macOS set none) it is $TMPDIR/noisesh-<uid>, created mode
// 0700, as tmux does with /tmp/tmux-<uid>; since another user could create
// that path first, it must be a real directory owned by this uid with no
// group or other access, or ErrRuntimeDir.
func RuntimeDir() (string, error) {
	if base := os.Getenv(envRuntimeDir); base != "" {
		return filepath.Join(base, AppDir), nil
	}
	uid := os.Getuid()
	dir := filepath.Join(os.TempDir(), runtimeFallbackPrefix+strconv.Itoa(uid))
	if err := os.Mkdir(dir, DirMode); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	switch {
	case !st.IsDir():
		return "", fmt.Errorf("%w: %s is not a directory", ErrRuntimeDir, dir)
	case st.Mode().Perm()&^DirMode != 0:
		return "", fmt.Errorf("%w: %s has mode %04o", ErrRuntimeDir, dir, st.Mode().Perm())
	case !ok || int(sys.Uid) != uid:
		return "", fmt.Errorf("%w: %s is not owned by uid %d", ErrRuntimeDir, dir, uid)
	}
	return dir, nil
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

// UserAuthorizedPath is an account's own authorized file, under its home
// directory: <home>/.noisesh/authorized.toml.
// A server cannot see the user's environment, so nothing else is honoured.
func UserAuthorizedPath(home string) string {
	return filepath.Join(home, HomeDirName, AuthorizedFile)
}
