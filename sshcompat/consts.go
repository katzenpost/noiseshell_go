package sshcompat

const (
	// ExitConnectionError is ssh's exit status when it fails before the
	// remote command runs, and for usage errors; rsync and git expect it.
	ExitConnectionError = 255

	// OptNoArg and OptWithArg are OpenSSH's getopt option string (ssh.c), split into the letters that
	// take no argument and the letters that take one.
	OptNoArg   = "1246ACGKMNTVXYZafgknqstvxy"
	OptWithArg = "BDEFIJLOPQRSWbceilmopw"

	// Long options noisesh adds beyond ssh for cobra conventions.
	longVersion = "--version"
	longHelp    = "--help"
	shortHelp   = "-h"
	endOfOpts   = "--"
	// LongPassphraseFD is the hidden noisesh-only option that reads the
	// identity passphrase from a file descriptor (tests and scripts).
	LongPassphraseFD = "--passphrase-fd"
	// LongPredict is the noisesh-only option that picks predictive local
	// echo, mosh's --predict: adaptive, always, never or experimental.
	LongPredict = "--predict"
	// NoFD is Invocation.PassphraseFD when the option is absent.
	NoFD = -1

	// Port range accepted by -p; ssh fatals on 0.
	minPort = 1
	maxPort = 65535

	// MaxVerbose caps repeated -v, as ssh does.
	MaxVerbose = 3
	// MaxForceTTY caps repeated -t (-tt forces a tty with no local tty).
	MaxForceTTY = 2

	// commandSeparator joins the argv elements after the destination.
	commandSeparator = " "
	// userSeparator splits user@host on its last occurrence.
	userSeparator = "@"
	// optionSeparator separates key and value in -o key=value; a space
	// is accepted too, as ssh does.
	optionSeparator = "="
)
