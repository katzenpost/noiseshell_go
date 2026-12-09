package agent

const (
	// SocketName is the agent socket file inside the runtime directory.
	SocketName = "agent.sock"
	// MasterSocketPrefix prefixes the connection-master sockets noisesh
	// creates in the runtime directory; the rest is a hash of
	// (host, port, user, protocol).
	MasterSocketPrefix = "master-"

	// BackendSoftKey is the only MVP key backend.
	BackendSoftKey = "softkey"
)
