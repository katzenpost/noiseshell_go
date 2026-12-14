package privsep

import (
	"log/slog"

	"github.com/katzenpost/noiseshell_go/internal/loginshell"
	"github.com/katzenpost/noiseshell_go/session"
)

// shellLookup resolves an account's login shell from the system user
// database; nil is loginshell.Lookup.
type shellLookup func(user string) (string, error)

// accountShell is the login shell a session for user runs, from the user
// database and never the server's inherited $SHELL; session.DefaultShell
// when the lookup fails or the shell field is empty.
func accountShell(lookup shellLookup, user string, log *slog.Logger) string {
	if lookup == nil {
		lookup = loginshell.Lookup
	}
	sh, err := lookup(user)
	if err != nil || sh == "" {
		log.Warn("login shell lookup failed; using default", "user", user, "shell", session.DefaultShell, "err", err)
		return session.DefaultShell
	}
	return sh
}
