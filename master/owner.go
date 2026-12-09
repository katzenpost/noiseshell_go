package master

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// ErrForeignMaster: the socket's peer runs as another user; it is never
// used or removed.
var ErrForeignMaster = errors.New("master: socket belongs to another user")

// ownUID is our uid; tests replace it.
var ownUID = os.Getuid

// checkPeer verifies that the process at the other end of c runs as us.
func checkPeer(c *net.UnixConn) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	uid := -1
	var perr error
	if err := rc.Control(func(fd uintptr) { uid, perr = peerUID(int(fd)) }); err != nil {
		return err
	}
	if perr != nil {
		return fmt.Errorf("master: peer credentials: %w", perr)
	}
	if uid != ownUID() {
		return fmt.Errorf("%w (uid %d)", ErrForeignMaster, uid)
	}
	return nil
}

// lockOwner takes the exclusive, non-blocking flock on path+LockSuffix
// that a master holds for its whole life (unlockOwner releases it). Holding it is what makes a
// master the socket's owner: a second master fails here with ErrInUse, and
// a socket file found while holding it is not another live master's.
func lockOwner(path string) (*os.File, error) {
	f, err := os.OpenFile(path+LockSuffix, os.O_RDWR|os.O_CREATE, SocketMode)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrInUse
		}
		return nil, fmt.Errorf("master: lock: %w", err)
	}
	// The previous owner unlinks the lock file before releasing it; a
	// lock won on that unlinked file proves nothing, so the file we hold
	// must still be the one at the path.
	if !samePath(f, path+LockSuffix) {
		f.Close()
		return nil, ErrInUse
	}
	return f, nil
}

// samePath reports whether f is the file currently at path.
func samePath(f *os.File, path string) bool {
	a, err := f.Stat()
	if err != nil {
		return false
	}
	b, err := os.Stat(path)
	return err == nil && os.SameFile(a, b)
}

// unlockOwner removes the lock file and then releases the lock, so no
// file is left behind and a new master locks a fresh one.
func unlockOwner(f *os.File, path string) {
	os.Remove(path + LockSuffix)
	f.Close()
}

// removeStale removes the socket file at path, which the caller found in
// use while holding the owner lock, but only after a connect to it failed
// and only if it is a socket: something answering there (even another
// user's process) is left alone.
func removeStale(path string) error {
	if c, err := net.DialTimeout("unix", path, ConnectTimeout); err == nil {
		c.Close()
		return ErrInUse
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("master: %s exists and is not a socket", path)
	}
	return os.Remove(path)
}
