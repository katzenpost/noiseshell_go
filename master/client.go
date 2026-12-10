package master

import (
	"context"
	"errors"
	"fmt"
	"io"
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

// ErrNotAccepted: the master ended the connection before accepting the
// request, as one that is exiting does; nothing ran, and the caller
// connects directly.
var ErrNotAccepted = errors.New("master: request not accepted")

// awaitAccepted reads the master's KindAccepted. A connection that ends
// first is ErrNotAccepted, unless ctx ended it.
func (c *Client) awaitAccepted(ctx context.Context) error {
	rec, err := readRecord(c.c)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: %v", ErrNotAccepted, err)
	}
	kind, _, err := decode(rec)
	if err != nil {
		return err
	}
	if kind != KindAccepted {
		return fmt.Errorf("%w: expected accepted, got kind %d", ErrProtocol, kind)
	}
	return nil
}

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
		// The master hung up without reading: nothing was passed.
		return session.ExitNoStatus, fmt.Errorf("%w: %v", ErrNotAccepted, err)
	}
	stop := context.AfterFunc(ctx, func() { c.c.Close() })
	defer stop()
	if err := c.awaitAccepted(ctx); err != nil {
		return session.ExitNoStatus, err
	}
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

// File asks the master for a file channel on its connection. The returned
// stream carries the file protocol; closing it ends the channel.
func (c *Client) File(ctx context.Context) (io.ReadWriteCloser, error) {
	rec, err := encode(KindFile, struct{}{})
	if err != nil {
		return nil, err
	}
	if _, err := c.c.Write(rec); err != nil {
		c.c.Close()
		return nil, fmt.Errorf("%w: %v", ErrNotAccepted, err)
	}
	// The master answers KindAccepted, then one Exit record: an error, or
	// code 0 after which the socket carries the file protocol.
	stop := context.AfterFunc(ctx, func() { c.c.Close() })
	if err := c.awaitAccepted(ctx); err != nil {
		stop()
		c.c.Close()
		return nil, err
	}
	rec, err = readRecord(c.c)
	if err != nil {
		stop()
		c.c.Close()
		return nil, fmt.Errorf("master: connection lost: %w", err)
	}
	kind, body, err := decode(rec)
	if err != nil || kind != KindExit {
		stop()
		c.c.Close()
		return nil, fmt.Errorf("%w: expected exit, got kind %d", ErrProtocol, kind)
	}
	var ex Exit
	if err := decMode.Unmarshal(body, &ex); err != nil {
		stop()
		c.c.Close()
		return nil, fmt.Errorf("%w: %v", ErrProtocol, err)
	}
	if ex.Error != "" {
		stop()
		c.c.Close()
		return nil, errors.New(ex.Error)
	}
	return &fileStream{UnixConn: c.c, stop: stop}, nil
}

// fileStream is the master socket as a file channel.
type fileStream struct {
	*net.UnixConn
	stop func() bool
}

func (f *fileStream) Close() error {
	f.stop()
	return f.UnixConn.Close()
}
