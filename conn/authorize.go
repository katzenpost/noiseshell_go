package conn

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/keyfile"
)

// Errors of the authorizers.
var (
	// ErrNotAuthorized is returned by Authorizers and wrapped by Accept.
	ErrNotAuthorized = errors.New("conn: client key is not authorized for the requested user")
	// ErrStrictModes: an authorized file, or its directory, is owned by
	// someone other than the user or root, or is group or world writable
	// (sshd's StrictModes). The file is ignored, so the login is refused.
	ErrStrictModes = errors.New("conn: authorized file ignored: bad ownership or modes")
	// ErrNoSuchUser: the requested account does not exist. Callers report
	// it to the client exactly like ErrNotAuthorized.
	ErrNoSuchUser = errors.New("conn: no such user")
)

// Authorizer decides whether a client static key may log in as user.
type Authorizer interface {
	Authorize(user, scheme string, key []byte) error
}

// FileAuthorizer is the TOML authorized.toml implementation for one
// account: a server that runs unprivileged serves only its own user, so a
// request for any other account is refused before the file is read.
type FileAuthorizer struct {
	// User is the only account that may be requested.
	User string
	// Path is that user's authorized.toml.
	Path string
	// UID is the account's uid for the strict-modes check; -1 skips the
	// ownership part of the check (tests).
	UID int
}

var _ Authorizer = (*FileAuthorizer)(nil)

// Authorize implements Authorizer.
func (f *FileAuthorizer) Authorize(user, scheme string, key []byte) error {
	if user != f.User {
		return fmt.Errorf("%w: user %q is not %q, the only account this server serves", ErrNotAuthorized, user, f.User)
	}
	return authorizeFile(f.Path, f.UID, user, scheme, key)
}

// UserAuthorizer serves every account on the host: a privileged server
// looks the user up and reads, in order, the operator's
// /etc/noisesh/authorized.d/<user>.toml if it exists, else the user's own
// <home>/.noisesh/authorized.toml (config.UserAuthorizedPath). Both
// pass StrictModes first. Lookup is os/user.Lookup when nil.
type UserAuthorizer struct {
	Lookup func(name string) (*user.User, error)
	// SystemDir is the operator's directory of <user>.toml files; "" is
	// config.SystemConfigDir/config.AuthorizedDir.
	SystemDir string
}

var _ Authorizer = (*UserAuthorizer)(nil)

// Authorize implements Authorizer.
func (a *UserAuthorizer) Authorize(name, scheme string, key []byte) error {
	u, err := a.lookup(name)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return fmt.Errorf("conn: uid of %s: %w", name, err)
	}
	path, err := a.systemPath(name)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		return authorizeFile(path, uid, name, scheme, key)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return authorizeFile(config.UserAuthorizedPath(u.HomeDir), uid, name, scheme, key)
}

// User looks the account up, so a caller can spawn as it.
func (a *UserAuthorizer) User(name string) (*user.User, error) { return a.lookup(name) }

func (a *UserAuthorizer) lookup(name string) (*user.User, error) {
	if _, err := config.SystemAuthorizedPath(name); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoSuchUser, err)
	}
	lookup := a.Lookup
	if lookup == nil {
		lookup = user.Lookup
	}
	u, err := lookup(name)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoSuchUser, err)
	}
	return u, nil
}

func (a *UserAuthorizer) systemPath(name string) (string, error) {
	p, err := config.SystemAuthorizedPath(name)
	if err != nil {
		return "", err
	}
	if a.SystemDir != "" {
		p = filepath.Join(a.SystemDir, filepath.Base(p))
	}
	return p, nil
}

// authorizeFile applies StrictModes to the authorized file and reads it (a
// missing file is an empty set), then looks for the key among the public
// key files it lists. Each key file must pass StrictModes too; one that is
// missing, unreadable or fails the check is skipped, and the refusal names
// it so a stale entry is easy to find.
func authorizeFile(path string, uid int, user, scheme string, key []byte) error {
	if err := StrictModes(path, uid); err != nil {
		return err
	}
	a, err := config.LoadAuthorized(path)
	if err != nil {
		return err
	}
	var skipped []error
	for _, k := range a.Keys {
		ok, err := keyFileHolds(k.File, uid, scheme, key)
		if ok {
			return nil
		}
		if err != nil {
			skipped = append(skipped, err)
		}
	}
	err = fmt.Errorf("%w: %s %s for %s", ErrNotAuthorized, keyfile.Fingerprint(scheme, key), scheme, user)
	if len(skipped) > 0 {
		err = fmt.Errorf("%w (skipped: %v)", err, errors.Join(skipped...))
	}
	return err
}

// keyFileHolds reports whether the public key file at path holds (scheme,
// key). Scheme names compare case-insensitively, as hpqc's registries do.
func keyFileHolds(path string, uid int, scheme string, key []byte) (bool, error) {
	if err := StrictModes(path, uid); err != nil {
		return false, err
	}
	pubs, err := keyfile.LoadPublic(path)
	if err != nil {
		return false, err
	}
	for _, p := range pubs {
		if strings.EqualFold(p.Scheme, scheme) && bytes.Equal(p.Public, key) {
			return true, nil
		}
	}
	return false, nil
}

// StrictModes is sshd's check on an authorized file before it is trusted:
// the file (when it exists) and its directory must be owned by uid or by
// root and be neither group nor world writable, and the file must be a
// regular file, not a symlink. uid -1 skips the ownership check.
func StrictModes(path string, uid int) error {
	if err := checkModes(filepath.Dir(path), uid, true); err != nil {
		return err
	}
	return checkModes(path, uid, false)
}

func checkModes(path string, uid int, wantDir bool) error {
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	switch {
	case wantDir && !st.IsDir():
		return fmt.Errorf("%w: %s is not a directory", ErrStrictModes, path)
	case !wantDir && !st.Mode().IsRegular():
		return fmt.Errorf("%w: %s is not a regular file", ErrStrictModes, path)
	case st.Mode().Perm()&groupWorldWritable != 0:
		return fmt.Errorf("%w: %s is group or world writable (%04o)", ErrStrictModes, path, st.Mode().Perm())
	}
	if uid < 0 {
		return nil
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != uid && sys.Uid != 0 {
		return fmt.Errorf("%w: %s is owned by uid %d, not %d or root", ErrStrictModes, path, sys.Uid, uid)
	}
	return nil
}

// groupWorldWritable are the permission bits StrictModes rejects.
const groupWorldWritable os.FileMode = 0o022
