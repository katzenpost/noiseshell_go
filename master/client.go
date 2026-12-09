package master

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/session"
)

// ErrNoMaster: no master listens on the socket (and a stale socket file
// was removed); the caller dials directly.
var ErrNoMaster = errors.New("master: no master is listening")

// Client is a connection to a master.
type Client struct {
	c *net.UnixConn
}

// Connect reaches the master at path. A missing socket, or one nothing
// listens on, is ErrNoMaster; the file is left for the next master to
// replace under its lock. A socket whose peer runs as another uid is
// ErrForeignMaster.
func Connect(path string) (*Client, error) {
	d := net.Dialer{Timeout: ConnectTimeout}
	c, err := d.Dial("unix", path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return nil, ErrNoMaster
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return nil, ErrNoMaster
		}
		return nil, err
	}
	uc := c.(*net.UnixConn)
	if err := checkPeer(uc); err != nil {
		uc.Close()
		return nil, err
	}
	return &Client{c: uc}, nil
}

// Run sends the request with stdin, stdout and stderr, forwards resize as
// winch messages, and returns the exit code the master reports. An Exit
// carrying an error is returned as that error with session.ExitNoStatus.
func (c *Client) Run(ctx context.Context, req Request, stdin, stdout, stderr *os.File, resize <-chan channel.Winch) (int, error) {
	defer c.c.Close()
	rec, err := encode(KindRequest, req)
	if err != nil {
		return session.ExitNoStatus, err
	}
	rights := unix.UnixRights(int(stdin.Fd()), int(stdout.Fd()), int(stderr.Fd()))
	if _, _, err := c.c.WriteMsgUnix(rec, rights, nil); err != nil {
		return session.ExitNoStatus, err
	}
	stop := context.AfterFunc(ctx, func() { c.c.Close() })
	defer stop()
	if resize != nil {
		go func() {
			for w := range resize {
				rec, err := encode(KindWinch, w)
				if err != nil {
					return
				}
				if _, err := c.c.Write(rec); err != nil {
					return
				}
			}
		}()
	}
	rec, err = readRecord(c.c)
	if err != nil {
		if ctx.Err() != nil {
			return session.ExitNoStatus, ctx.Err()
		}
		return session.ExitNoStatus, fmt.Errorf("master: connection lost: %w", err)
	}
	kind, body, err := decode(rec)
	if err != nil {
		return session.ExitNoStatus, err
	}
	if kind != KindExit {
		return session.ExitNoStatus, fmt.Errorf("%w: expected exit, got kind %d", ErrProtocol, kind)
	}
	var ex Exit
	if err := decMode.Unmarshal(body, &ex); err != nil {
		return session.ExitNoStatus, fmt.Errorf("%w: %v", ErrProtocol, err)
	}
	if ex.Error != "" {
		return ex.Code, errors.New(ex.Error)
	}
	return ex.Code, nil
}
