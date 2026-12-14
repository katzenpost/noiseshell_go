// Package udprelay is a UDP forwarder for tests: QUIC clients dial it,
// it forwards to one server, and Down drops every packet both ways to
// simulate an outage (a suspended laptop, a lost network). Each client
// address gets its own upstream socket, so a client that migrates to a
// new socket appears to the server from a new address, as it would after
// changing networks.
package udprelay

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

const (
	network = "udp"
	// bufSize holds the largest UDP datagram.
	bufSize = 64 << 10
)

// Relay forwards datagrams between clients and a server.
type Relay struct {
	front  *net.UDPConn
	server *net.UDPAddr
	down   atomic.Bool
	mu     sync.Mutex
	ups    map[string]*net.UDPConn
	closed bool
}

// New starts a relay on a loopback port to server ("host:port"), closed
// when the test ends.
func New(t testing.TB, server string) *Relay {
	t.Helper()
	sa, err := net.ResolveUDPAddr(network, server)
	if err != nil {
		t.Fatal(err)
	}
	front, err := net.ListenUDP(network, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r := &Relay{front: front, server: sa, ups: map[string]*net.UDPConn{}}
	go r.run()
	t.Cleanup(r.Close)
	return r
}

// Addr is the address clients dial.
func (r *Relay) Addr() string { return r.front.LocalAddr().String() }

// Down drops every packet from now on (true) or forwards again (false).
func (r *Relay) Down(down bool) { r.down.Store(down) }

// Close stops the relay.
func (r *Relay) Close() {
	r.mu.Lock()
	r.closed = true
	for _, u := range r.ups {
		u.Close()
	}
	r.mu.Unlock()
	r.front.Close()
}

func (r *Relay) run() {
	buf := make([]byte, bufSize)
	for {
		n, from, err := r.front.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if r.down.Load() {
			continue
		}
		up := r.upstream(from)
		if up == nil {
			return
		}
		up.Write(buf[:n])
	}
}

// upstream returns the socket that carries from's packets to the server,
// starting the goroutine that carries the server's back.
func (r *Relay) upstream(from *net.UDPAddr) *net.UDPConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	if u, ok := r.ups[from.String()]; ok {
		return u
	}
	u, err := net.DialUDP(network, nil, r.server)
	if err != nil {
		return nil
	}
	r.ups[from.String()] = u
	go func() {
		buf := make([]byte, bufSize)
		for {
			n, err := u.Read(buf)
			if err != nil {
				return
			}
			if r.down.Load() {
				continue
			}
			r.front.WriteToUDP(buf[:n], from)
		}
	}()
	return u
}
