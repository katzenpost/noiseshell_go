package unixsock

import "time"

const (
	// LockSuffix names the lock file beside the socket that the owner
	// holds (flock) for as long as it listens.
	LockSuffix = ".lock"
	// ProbeTimeout bounds the connect that decides whether a socket file
	// found at the path is stale.
	ProbeTimeout = 2 * time.Second
	// DirMode is the permission of a socket directory Listen creates.
	DirMode = 0o700
)
