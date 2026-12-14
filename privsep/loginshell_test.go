package privsep

import (
	"errors"
	"log/slog"
	"os/user"
	"testing"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/session"
)

const (
	accountShellPath   = "/usr/local/bin/bash"
	inheritedShellPath = "/bin/inherited"
)

func fixedShell(sh string, err error) shellLookup {
	return func(string) (string, error) { return sh, err }
}

func testSupervisor(t *testing.T, euid int, lookup shellLookup) (*Supervisor, *user.User) {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	t.Setenv("SHELL", inheritedShellPath)
	s := &Supervisor{
		cfg:         &config.Server{},
		log:         slog.New(slog.DiscardHandler),
		geteuid:     func() int { return euid },
		shellLookup: lookup,
		userLookup:  &conn.UserAuthorizer{Lookup: func(string) (*user.User, error) { return u, nil }},
	}
	return s, u
}

func TestAccountShell(t *testing.T) {
	for _, tc := range []struct {
		name   string
		euid   int
		lookup shellLookup
		want   string
	}{
		{"root gets the account shell", 0, fixedShell(accountShellPath, nil), accountShellPath},
		{"unprivileged ignores inherited SHELL", 1000, fixedShell(accountShellPath, nil), accountShellPath},
		{"root lookup failure", 0, fixedShell("", errors.New("no getent")), session.DefaultShell},
		{"unprivileged lookup failure", 1000, fixedShell("", errors.New("no getent")), session.DefaultShell},
		{"root empty shell", 0, fixedShell("", nil), session.DefaultShell},
		{"unprivileged empty shell", 1000, fixedShell("", nil), session.DefaultShell},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, u := testSupervisor(t, tc.euid, tc.lookup)
			p, cred, err := s.account(u.Username)
			if err != nil {
				t.Fatal(err)
			}
			if (cred != nil) != (tc.euid == 0) {
				t.Fatalf("credential = %v for euid %d", cred, tc.euid)
			}
			if p.Shell != tc.want {
				t.Fatalf("Shell = %q; want %q", p.Shell, tc.want)
			}
		})
	}
}

func TestAccountShellLooksUpTheAccount(t *testing.T) {
	var asked string
	s, u := testSupervisor(t, 0, func(name string) (string, error) { asked = name; return accountShellPath, nil })
	if _, _, err := s.account(u.Username); err != nil {
		t.Fatal(err)
	}
	if asked != u.Username {
		t.Fatalf("looked up %q; want %q", asked, u.Username)
	}
}

func TestBrokerSessionShell(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	t.Setenv("SHELL", inheritedShellPath)
	for _, tc := range []struct {
		name   string
		lookup shellLookup
		want   string
	}{
		{"account shell", fixedShell(accountShellPath, nil), accountShellPath},
		{"lookup failure", fixedShell("", errors.New("no passwd")), session.DefaultShell},
		{"empty shell", fixedShell("", nil), session.DefaultShell},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &Broker{Config: &config.Server{}, Log: slog.New(slog.DiscardHandler), user: u, shellLookup: tc.lookup}
			if got := b.session().Shell; got != tc.want {
				t.Fatalf("Shell = %q; want %q", got, tc.want)
			}
		})
	}
}
