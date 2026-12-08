package channel

import "time"

// Channel types (the Open frame's Type field).
const (
	TypeSession      = "session"
	TypeFile         = "file"
	TypeDirectTCP    = "direct_tcp"
	TypeForwardedTCP = "forwarded_tcp"
)

// Session channel request kinds (the Request frame's Kind field).
const (
	RequestPTY        = "pty"
	RequestEnv        = "env"
	RequestShell      = "shell"
	RequestExec       = "exec"
	RequestSubsystem  = "subsystem"
	RequestWinch      = "winch"
	RequestSignal     = "signal"
	RequestExitStatus = "exit_status"
	RequestExitSignal = "exit_signal"
)

// EchoAckDelay is how long after a keystroke reaches the PTY the server
// emits an echo_ack marker (PLAN section 2, mosh).
const EchoAckDelay = 50 * time.Millisecond
