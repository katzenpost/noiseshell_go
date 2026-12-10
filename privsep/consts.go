package privsep

import "time"

// Role names accepted by noiseshd --role.
const (
	RoleKey       = "key"
	RoleTransport = "transport"
	RoleSession   = "session"

	// RoleFlag is the hidden flag that selects a role on re-exec.
	RoleFlag = "role"
	// NoPrivsepFlag runs every role in one process (development).
	NoPrivsepFlag = "no-privsep"

	// Hidden flags that carry a session role's non-secret parameters from
	// the broker; the cipher material comes from the transport over the
	// socketpair, never on the command line.
	FlagUser      = "user"
	FlagHome      = "home"
	FlagShell     = "shell"
	FlagAcceptEnv = "accept-env"
	// File-mode parameters of a session role: the resolved root and the
	// [file] policy.
	FlagFileRoot     = "file-root"
	FlagFileReadOnly = "file-read-only"
	FlagFileAllow    = "file-allow"
	FlagFileDeny     = "file-deny"
	// Forwarding policy flags of a session role; absent means not allowed.
	FlagForwardLocal   = "forward-local"
	FlagForwardRemote  = "forward-remote"
	FlagForwardGateway = "forward-gateway-ports"

	// rejectNoFileRoot is the open_err message when the file root cannot
	// be opened for the account.
	rejectNoFileRoot = "file mode is not available for this account"

	// ExtraFiles indices (the inherited descriptor is extraFileBase+index)
	// for each role: the endowment the broker hands it.
	fdKeyLog     = 0
	fdKeyHostKey = 1
	fdKeyIPC     = 2
	// fdKeyStatus is the key role's socket to the broker, which carries
	// its one SandboxStatus and is then closed.
	fdKeyStatus = 3

	fdTransportLog       = 0
	fdTransportBrokerIPC = 1
	fdTransportKeyIPC    = 2
	fdTransportListener0 = 3 // first listener; the rest follow in order

	fdSessionLog  = 0
	fdSessionPair = 1

	// extraFileBase is Go's offset: ExtraFiles entry i is descriptor 3+i.
	extraFileBase = 3

	// LinuxEmptyChroot is the empty, root-owned directory the transport
	// role is chrooted into on Linux when the server runs as root; on
	// FreeBSD Capsicum removes filesystem authority instead.
	LinuxEmptyChroot = "/var/empty"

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
	// RoleExitGrace is how long Run waits, after the broker socket
	// closes, for the role that closed it to exit so it can be named.
	RoleExitGrace = 2 * time.Second
)

// Roles lists the valid role names.
var Roles = []string{RoleKey, RoleTransport, RoleSession}

// LogFD is the inherited descriptor every role writes its log to (the
// broker's stderr), 3 + the per-role log index.
func LogFD() int { return extraFileBase + fdKeyLog }
