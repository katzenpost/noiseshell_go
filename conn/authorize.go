package conn

import (
	"errors"
	"fmt"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/keyfile"
)

// ErrNotAuthorized is returned by Authorizers and wrapped by Accept.
var ErrNotAuthorized = errors.New("conn: client key is not authorized for the requested user")

// Authorizer decides whether a client static key may log in as user.
type Authorizer interface {
	Authorize(user, scheme string, key []byte) error
}

// FileAuthorizer is the TOML authorized.toml implementation for one user:
// this phase runs sessions as the server's own user only, so a request for
// any other account is refused before the file is read.
type FileAuthorizer struct {
	// User is the only account that may be requested.
	User string
	// Path is that user's authorized.toml.
	Path string
}

var _ Authorizer = (*FileAuthorizer)(nil)

// Authorize implements Authorizer.
func (f *FileAuthorizer) Authorize(user, scheme string, key []byte) error {
	if user != f.User {
		return fmt.Errorf("%w: user %q is not %q, the only account this server serves", ErrNotAuthorized, user, f.User)
	}
	a, err := config.LoadAuthorized(f.Path)
	if err != nil {
		return err
	}
	if !a.Authorized(scheme, key) {
		return fmt.Errorf("%w: %s %s for %s", ErrNotAuthorized, keyfile.Fingerprint(scheme, key), scheme, user)
	}
	return nil
}
