package master

import (
	"errors"
	"fmt"
	"net"
	"os"

	"github.com/katzenpost/noiseshell_go/unixsock"
)

// ErrForeignMaster: the socket's peer runs as another user; it is never
// used or removed.
var ErrForeignMaster = errors.New("master: socket belongs to another user")

// ownUID is our uid; tests replace it.
var ownUID = os.Getuid

// checkPeer verifies that the process at the other end of c runs as us.
func checkPeer(c *net.UnixConn) error {
	err := unixsock.CheckPeer(c, ownUID())
	if errors.Is(err, unixsock.ErrForeignPeer) {
		return fmt.Errorf("%w: %v", ErrForeignMaster, err)
	}
	return err
}
