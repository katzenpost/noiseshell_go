// Package osc7577 builds Program Resume Protocol reports (OSC 7577,
// https://www.superlogical.com/rex/docs/build/program-resume, revision
// 0.6): a program tells a terminal that set OSC7577_TOKEN which command
// brings it back after the terminal restarts, and clears that on a normal
// quit. Reports are authenticated with SHA-256 over the body and the
// token, so output that does not know the token (a remote host's) cannot
// plant a command.
package osc7577

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// EnvToken is the variable a supporting terminal sets.
	EnvToken = "OSC7577_TOKEN"
	// MaxSequence is the longest sequence, opener and terminator
	// included, that every terminal must accept.
	MaxSequence = 2048

	minToken     = 22
	maxToken     = 64
	tokenAlpha   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
	opener       = "\x1b]7577;"
	terminator   = "\x1b\\"
	pairSep      = ":"
	argvSep      = ","
	macKey       = ":mac="
	keyPID       = "pid="
	keyTime      = "time="
	keyArgv      = "argv="
	keyCwd       = "cwd="
	clearPair    = "clear=1"
	optionPrefix = "-"
)

var (
	// ErrToken is returned for a token outside 22-64 [A-Za-z0-9_-].
	ErrToken = errors.New("osc7577: malformed token")
	// ErrArgv is returned for an empty argv, a first element that is not a
	// bare command name or an absolute path, or a control character.
	ErrArgv = errors.New("osc7577: argv must start with a command name or absolute path and hold no control characters")
	// ErrCwd is returned for a relative or unprintable working directory.
	ErrCwd = errors.New("osc7577: cwd must be an absolute path without control characters")
	// ErrTooLong is returned when the report exceeds MaxSequence.
	ErrTooLong = errors.New("osc7577: report longer than terminals must accept")
)

// lookupEnv is os.LookupEnv; a variable so the package has one seam.
var lookupEnv = os.LookupEnv

// TakeToken returns the terminal's token and removes it from the
// environment, so nothing this process starts or forwards (SendEnv)
// inherits it. ok is false when the terminal does not support resume.
func TakeToken() (token string, ok bool) {
	token, ok = lookupEnv(EnvToken)
	if ok {
		os.Unsetenv(EnvToken)
	}
	return token, ok && token != ""
}

// Report returns the sequence that asks the terminal to resume argv in
// cwd ("" for none) when it restarts. pid is the owning process and now
// the current Unix time; build a fresh report each time, never resend one.
func Report(token string, pid int, now int64, argv []string, cwd string) (string, error) {
	if len(argv) == 0 || !programOK(argv[0]) {
		return "", ErrArgv
	}
	enc := make([]string, len(argv))
	for i, a := range argv {
		if !printable(a) {
			return "", ErrArgv
		}
		enc[i] = base64.StdEncoding.EncodeToString([]byte(a))
	}
	body := head(pid, now) + pairSep + keyArgv + strings.Join(enc, argvSep)
	if cwd != "" {
		if !filepath.IsAbs(cwd) || !printable(cwd) {
			return "", ErrCwd
		}
		body += pairSep + keyCwd + base64.StdEncoding.EncodeToString([]byte(cwd))
	}
	return seal(token, body)
}

// Clear returns the sequence that withdraws pid's report: send it on a
// normal quit, not on a hangup, a termination signal or a lost terminal.
func Clear(token string, pid int, now int64) (string, error) {
	return seal(token, head(pid, now)+pairSep+clearPair)
}

func head(pid int, now int64) string {
	return keyPID + strconv.Itoa(pid) + pairSep + keyTime + strconv.FormatInt(now, 10)
}

// seal appends the MAC, SHA-256(body ":" token) in lower-case hex, and
// frames the body.
func seal(token, body string) (string, error) {
	if !tokenOK(token) {
		return "", ErrToken
	}
	sum := sha256.Sum256([]byte(body + pairSep + token))
	s := opener + body + macKey + hex.EncodeToString(sum[:]) + terminator
	if len(s) > MaxSequence {
		return "", ErrTooLong
	}
	return s, nil
}

func tokenOK(t string) bool {
	if len(t) < minToken || len(t) > maxToken {
		return false
	}
	for i := 0; i < len(t); i++ {
		if !strings.ContainsRune(tokenAlpha, rune(t[i])) {
			return false
		}
	}
	return true
}

// programOK: a bare command name (no slash, no leading dash) or an
// absolute path.
func programOK(p string) bool {
	if p == "" || strings.HasPrefix(p, optionPrefix) {
		return false
	}
	return filepath.IsAbs(p) || !strings.ContainsRune(p, filepath.Separator)
}

// printable rejects C0, DEL and C1 controls, and invalid UTF-8 (the
// terminal rejects both).
func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	return true
}
