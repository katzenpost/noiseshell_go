package privsep

// Role names accepted by noiseshd --role.
const (
	RoleKey       = "key"
	RoleTransport = "transport"
	RoleSession   = "session"

	// RoleFlag is the hidden flag that selects a role on re-exec.
	RoleFlag = "role"

	// ServiceUser is the unprivileged account the key and transport roles
	// run as.
	ServiceUser = "noisesh"
)

// Roles lists the valid role names.
var Roles = []string{RoleKey, RoleTransport, RoleSession}
