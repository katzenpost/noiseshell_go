package session

import "time"

const (
	// DefaultShell runs commands when neither the user's shell nor $SHELL
	// is known.
	DefaultShell = "/bin/sh"
	// ShellCommandFlag makes the shell run one command string.
	ShellCommandFlag = "-c"

	// HangupGrace is how long after SIGHUP a child gets before SIGKILL
	// when the client closes the channel first.
	HangupGrace = time.Second

	// ExitNoStatus is returned by Run when the channel ended without an
	// exit_status or exit_signal: ssh's 255.
	ExitNoStatus = 255
	// ExitSignalBase plus the signal number is the exit code for a command
	// that died from a signal, as shells report it.
	ExitSignalBase = 128

	// signalPrefix is stripped from Go's signal names on the wire
	// (RFC 4254 section 6.10 spells signals without it).
	signalPrefix = "SIG"

	// Environment variable names the server sets for the child.
	envHome    = "HOME"
	envUser    = "USER"
	envLogname = "LOGNAME"
	envShell   = "SHELL"
	envPath    = "PATH"
	// DefaultPath is the child's PATH when the server has none.
	DefaultPath = "/usr/local/bin:/usr/bin:/bin"
)
