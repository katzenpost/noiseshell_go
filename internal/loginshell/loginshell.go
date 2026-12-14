// Package loginshell finds an account's login shell in the system user
// database without cgo: os/user exposes no shell, so it asks getent(1)
// where that exists (FreeBSD, Linux; NSS, LDAP and NIS included), dscl(1)
// on macOS (whose /etc/passwd lacks regular users), and otherwise reads
// /etc/passwd itself.
package loginshell

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	// Timeout bounds one getent or dscl run.
	Timeout = 5 * time.Second
	// PasswdPath is the file read when no lookup tool exists.
	PasswdPath = "/etc/passwd"

	getentName  = "getent"
	getentDB    = "passwd"
	dsclName    = "dscl"
	dsclNode    = "."
	dsclRead    = "-read"
	dsclUsers   = "/Users/"
	dsclKey     = "UserShell"
	darwinGOOS  = "darwin"
	passwdField = 7 // name:password:uid:gid:gecos:home:shell
	shellField  = passwdField - 1
)

// ErrUserName is a name that cannot be an account name.
var ErrUserName = errors.New("loginshell: invalid user name")

// ErrNotFound is an account, or its shell, absent from the database.
var ErrNotFound = errors.New("loginshell: no login shell")

// validName is the portable account name set (POSIX 3.437), plus a
// trailing $ for machine accounts. It never starts with '-', so the name
// cannot become an option of the tool that receives it.
var validName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*\$?$`)

// Lookuper resolves login shells. Its zero value uses the host's tools;
// the fields are seams for tests.
type Lookuper struct {
	// Run executes a lookup tool and returns its standard output; nil runs
	// it with exec.CommandContext.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// LookPath finds a tool; nil is exec.LookPath.
	LookPath func(string) (string, error)
	// GOOS picks the platform path; "" is runtime.GOOS.
	GOOS string
	// Passwd is the passwd file read as the last resort; "" is PasswdPath.
	Passwd string
	// Timeout bounds one tool run; 0 is Timeout.
	Timeout time.Duration
}

// Lookup is the zero Lookuper's Shell.
func Lookup(user string) (string, error) { return (&Lookuper{}).Shell(user) }

// Shell returns user's login shell: getent when it exists, else dscl on
// macOS, else the passwd file. An empty shell field is ErrNotFound.
func (l *Lookuper) Shell(user string) (string, error) {
	if !validName.MatchString(user) {
		return "", fmt.Errorf("%w: %q", ErrUserName, user)
	}
	if path, err := l.lookPath(getentName); err == nil {
		out, err := l.run(path, getentDB, user)
		if err != nil {
			return "", fmt.Errorf("loginshell: %s %s %s: %w", getentName, getentDB, user, err)
		}
		return ParsePasswd(bytes.NewReader(out), user)
	}
	if l.goos() == darwinGOOS {
		path, err := l.lookPath(dsclName)
		if err != nil {
			return "", fmt.Errorf("loginshell: %w", err)
		}
		out, err := l.run(path, dsclNode, dsclRead, dsclUsers+user, dsclKey)
		if err != nil {
			return "", fmt.Errorf("loginshell: %s %s: %w", dsclName, user, err)
		}
		return ParseDscl(out)
	}
	f, err := os.Open(l.passwd())
	if err != nil {
		return "", fmt.Errorf("loginshell: %w", err)
	}
	defer f.Close()
	return ParsePasswd(f, user)
}

func (l *Lookuper) run(path string, args ...string) ([]byte, error) {
	t := l.Timeout
	if t == 0 {
		t = Timeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), t)
	defer cancel()
	if l.Run != nil {
		return l.Run(ctx, path, args...)
	}
	// An argv, never a shell: the name reaches the tool as one argument.
	return exec.CommandContext(ctx, path, args...).Output()
}

func (l *Lookuper) lookPath(name string) (string, error) {
	if l.LookPath != nil {
		return l.LookPath(name)
	}
	return exec.LookPath(name)
}

func (l *Lookuper) goos() string {
	if l.GOOS != "" {
		return l.GOOS
	}
	return runtime.GOOS
}

func (l *Lookuper) passwd() string {
	if l.Passwd != "" {
		return l.Passwd
	}
	return PasswdPath
}

// ParsePasswd returns the shell of user's first well-formed entry in
// passwd(5) lines, as /etc/passwd and getent print them. Comments, NIS
// +/- lines and lines without seven fields are skipped.
func ParsePasswd(r io.Reader, user string) (string, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' || line[0] == '+' || line[0] == '-' {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) != passwdField || f[0] != user {
			continue
		}
		if sh := strings.TrimSpace(f[shellField]); sh != "" {
			return sh, nil
		}
		return "", fmt.Errorf("%w: %s has an empty shell field", ErrNotFound, user)
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("loginshell: %w", err)
	}
	return "", fmt.Errorf("%w: %s", ErrNotFound, user)
}

// ParseDscl returns the UserShell value of `dscl . -read /Users/<u>
// UserShell`: "UserShell: /bin/zsh", or the key alone on its line and the
// value indented on the next, as dscl prints values with spaces.
func ParseDscl(out []byte) (string, error) {
	lines := strings.Split(string(out), "\n")
	for i, line := range lines {
		v, ok := strings.CutPrefix(line, dsclKey+":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if v == "" && i+1 < len(lines) && strings.HasPrefix(lines[i+1], " ") {
			v = strings.TrimSpace(lines[i+1])
		}
		if v == "" {
			break
		}
		return v, nil
	}
	return "", fmt.Errorf("%w: no %s in dscl output", ErrNotFound, dsclKey)
}
