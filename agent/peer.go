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

// checkPeer verifies that the process at the other end of c runs as us.
// The server calls it on every accepted connection and the client on
// every dial: the socket's 0600 mode is not the only guard.
func checkPeer(c *net.UnixConn) error {
	err := unixsock.CheckPeer(c, ownUID())
	if errors.Is(err, unixsock.ErrForeignPeer) {
		return fmt.Errorf("%w: %v", ErrForeignAgent, err)
	}
	return err
}
