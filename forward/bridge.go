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
// A channel that ends other than by eof (the connection died) closes the
// connection outright, so a copy blocked reading an idle one returns.
func Bridge(ch mux.Channel, c net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(ch, c); err != nil {
			c.Close()
		}
		ch.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		if _, err := io.Copy(c, ch); err != nil {
			c.Close()
			return
		}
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
