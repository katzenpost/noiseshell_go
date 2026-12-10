package forward

import (
	"io"
	"net"
	"sync"

	"github.com/katzenpost/noiseshell_go/mux"
)

// halfCloser is a connection that can end its write side alone; TCP
// connections are.
type halfCloser interface {
	CloseWrite() error
}

// Bridge copies bytes between a channel and a connection in both
// directions, propagating each half-close: the connection's EOF becomes
// eof on the channel, the channel's eof becomes a shutdown of the
// connection's write side. It returns when both directions have ended.
func Bridge(ch mux.Channel, c net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(ch, c)
		ch.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		io.Copy(c, ch)
		if hc, ok := c.(halfCloser); ok {
			hc.CloseWrite()
		} else {
			c.Close()
		}
	}()
	wg.Wait()
	ch.Close()
	c.Close()
}
