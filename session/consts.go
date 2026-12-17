package session

import "time"

const (
	// DefaultShell runs commands when neither the user's shell nor $SHELL
	// is known.
	DefaultShell = "/bin/sh"
	// ShellCommandFlag makes the shell run one command string.
	ShellCommandFlag = "-c"
	// LoginShellPrefix starts argv[0] of a shell request's shell, which
	// makes it a login shell.
	LoginShellPrefix = "-"
	// RootDir is the working directory when the account's home cannot be
	// entered.
	RootDir = "/"

	// HangupGrace is how long after SIGHUP a child gets before SIGKILL
	// when the client closes the channel first.
	HangupGrace = time.Second

	// OutputDrainGrace is how long after the command exits the server
	// waits for its output to end before it stops waiting for EOF: a
	// background descendant can hold the pipes open indefinitely. After
	// it, output is still taken until it pauses for OutputIdle, then the
	// exit is reported.
	OutputDrainGrace = time.Second
	OutputIdle       = 100 * time.Millisecond

	// drainBuffer is the read size for the command's output.
	drainBuffer = 32 << 10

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
