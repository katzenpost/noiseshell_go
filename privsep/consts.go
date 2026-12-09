package privsep

import "time"

// Role names accepted by noiseshd --role.
const (
	RoleKey       = "key"
	RoleTransport = "transport"
	RoleSession   = "session"

	// RoleFlag is the hidden flag that selects a role on re-exec.
	RoleFlag = "role"
	// NoPrivsepFlag runs every role in one process (phase 2).
	NoPrivsepFlag = "no-privsep"

	// ServiceUser is the unprivileged account the key and transport roles
	// run as.
	ServiceUser = "noisesh"

	// HostLineScheme is the URL scheme of the line an operator publishes
	// (PLAN section 6): noisesh://host:port/#proto=<string>&key=<base64>.
	HostLineScheme = "noisesh"
	HostLineProto  = "proto"
	HostLineKey    = "key"

	// AcceptRetryDelay is the pause after a transient accept error.
	AcceptRetryDelay = 100 * time.Millisecond
	// ShutdownGrace is how long Serve waits for sessions after its context
	// ends before returning.
	ShutdownGrace = 2 * time.Second
)

// Roles lists the valid role names.
var Roles = []string{RoleKey, RoleTransport, RoleSession}
