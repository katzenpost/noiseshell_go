package relay

import (
	"os"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
)

// plainConn is the session side of a bare-stream relay: the socketpair
// carries the one stream's bytes with no framing.
type plainConn struct {
	f    *os.File
	caps transport.Caps
}

var _ transport.Conn = (*plainConn)(nil)

func (c *plainConn) Read(p []byte) (int, error)  { return c.f.Read(p) }
func (c *plainConn) Write(p []byte) (int, error) { return c.f.Write(p) }
func (c *plainConn) Close() error                { return c.f.Close() }
func (c *plainConn) Caps() transport.Caps        { return c.caps }
func (c *plainConn) Binding() []byte             { return nil }
func (c *plainConn) RemoteAddr() string          { return "relay" }
func (c *plainConn) SetDeadline(time.Time) error { return nil }
