package unixsock

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

var (
	// ErrInUse: another process owns the socket (holds its lock or
	// answers on it).
	ErrInUse = errors.New("unixsock: another process owns the socket")
	// ErrForeignPeer: the process at the other end runs as another uid.
	ErrForeignPeer = errors.New("unixsock: peer runs as another user")
)

// Listener is a unix socket listener that owns its path: the owner lock is
// held until Close, which removes the socket and the lock file.
type Listener struct {
	*net.UnixListener
	path string
	lock *os.File
	once sync.Once
}

// Listen becomes the owner of path: it takes the owner lock (ErrInUse if
// another owner holds it), removes a stale socket file left by an owner
// that died (only after a connect to it fails, and only a socket), binds
// the socket and sets its permission bits to mode.
func Listen(path string, mode os.FileMode) (*Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), DirMode); err != nil {
		return nil, err
	}
	lock, err := lockOwner(path, mode)
	if err != nil {
		return nil, err
	}
	l, err := listenUnix(path)
	if errors.Is(err, syscall.EADDRINUSE) {
		if err = removeStale(path); err == nil {
			l, err = listenUnix(path)
		}
	}
	if err == nil {
		if err = os.Chmod(path, mode); err != nil {
			l.Close()
		}
	}
	if err != nil {
		unlockOwner(lock, path)
		return nil, err
	}
	return &Listener{UnixListener: l, path: path, lock: lock}, nil
}

// Path is the socket path.
func (l *Listener) Path() string { return l.path }

// Close stops listening, removes the socket and the lock file, and then
// releases the owner lock.
func (l *Listener) Close() error {
	err := l.UnixListener.Close()
	l.once.Do(func() { unlockOwner(l.lock, l.path) })
	return err
}

func listenUnix(path string) (*net.UnixListener, error) {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(true)
	return l, nil
}

// lockOwner takes the exclusive, non-blocking flock on path+LockSuffix.
// Holding it is what makes a listener the socket's owner: a second one
// fails here with ErrInUse, and a socket file found while holding it is
// not another live owner's.
func lockOwner(path string, mode os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path+LockSuffix, os.O_RDWR|os.O_CREATE, mode)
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
		return nil, fmt.Errorf("unixsock: lock: %w", err)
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
// file is left behind and a new owner locks a fresh one.
func unlockOwner(f *os.File, path string) {
	os.Remove(path + LockSuffix)
	f.Close()
}

// removeStale removes the socket file at path, which the caller found in
// use while holding the owner lock, but only after a connect to it failed
// and only if it is a socket: something answering there (even another
// user's process) is left alone.
func removeStale(path string) error {
	if c, err := net.DialTimeout("unix", path, ProbeTimeout); err == nil {
		c.Close()
		return ErrInUse
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("unixsock: %s exists and is not a socket", path)
	}
	return os.Remove(path)
}

// Cred is the identity of the process at the other end of a unix socket,
// as the kernel recorded it at connect time.
type Cred struct {
	UID int
	PID int
}

// PeerCred is the uid and pid of the process at the other end of c, from
// the kernel: SO_PEERCRED on Linux, LOCAL_PEERCRED (and LOCAL_PEERPID on
// macOS) on FreeBSD and macOS. Elsewhere it is an error.
func PeerCred(c *net.UnixConn) (Cred, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return Cred{}, err
	}
	var cred Cred
	var perr error
	if err := rc.Control(func(fd uintptr) { cred, perr = peerCred(int(fd)) }); err != nil {
		return Cred{}, err
	}
	if perr != nil {
		return Cred{}, fmt.Errorf("unixsock: peer credentials: %w", perr)
	}
	return cred, nil
}

// PeerUID is the uid of the process at the other end of c.
func PeerUID(c *net.UnixConn) (int, error) {
	cred, err := PeerCred(c)
	return cred.UID, err
}

// CheckPeer verifies that the process at the other end of c runs as uid;
// otherwise it is ErrForeignPeer.
func CheckPeer(c *net.UnixConn, uid int) error {
	got, err := PeerUID(c)
	if err != nil {
		return err
	}
	if got != uid {
		return fmt.Errorf("%w (uid %d)", ErrForeignPeer, got)
	}
	return nil
}
