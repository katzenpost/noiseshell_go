package agent

import (
	"errors"
	"fmt"
	"net"
	"os"

	"github.com/katzenpost/noiseshell_go/unixsock"
)

var (
	// ErrAgentRunning: another agent owns the socket (holds its lock or
	// answers on it).
	ErrAgentRunning = errors.New("agent: another agent owns the socket")
	// ErrForeignAgent: the process at the other end of the agent socket
	// runs as another user.
	ErrForeignAgent = errors.New("agent: socket peer runs as another user")
)

// ownUID is our uid; tests replace it.
var ownUID = os.Getuid

// checkPeerUID verifies that the process at the other end of c runs as
// uid. The server calls it on every accepted connection with its own uid
// and the client on every dial: the socket's 0600 mode is not the only
// guard.
func checkPeerUID(c *net.UnixConn, uid int) error {
	err := unixsock.CheckPeer(c, uid)
	if errors.Is(err, unixsock.ErrForeignPeer) {
		return fmt.Errorf("%w: %v", ErrForeignAgent, err)
	}
	return err
}
