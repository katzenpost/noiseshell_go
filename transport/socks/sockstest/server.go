package sockstest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
)

// RFC 1928 constants.
const (
	version        = 0x05
	methodNoAuth   = 0x00
	methodNone     = 0xff
	cmdConnect     = 0x01
	atypIPv4       = 0x01
	atypDomain     = 0x03
	atypIPv6       = 0x04
	repSuccess     = 0x00
	repFailure     = 0x01
	repCmdNotSupp  = 0x07
	repAtypNotSupp = 0x08
	reserved       = 0x00
)

// Server is one in-process SOCKS5 proxy.
type Server struct {
	l net.Listener
	// Resolve maps a requested destination (host:port, host as the client
	// sent it) to the address actually dialed; nil dials it unchanged.
	Resolve func(dest string) string

	mu      sync.Mutex
	dests   []string
	closing bool
}

// Start listens on loopback and serves until Close.
func Start() (*Server, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{l: l}
	go s.serve()
	return s, nil
}

// Addr is the proxy's host:port.
func (s *Server) Addr() string { return s.l.Addr().String() }

// URL is the proxy as a socks5:// URL for Options.Proxy.
func (s *Server) URL() string { return "socks5://" + s.Addr() }

// Destinations returns every destination requested so far.
func (s *Server) Destinations() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.dests...)
}

// Close stops the listener.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	return s.l.Close()
}

func (s *Server) serve() {
	for {
		c, err := s.l.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	dest, err := s.negotiate(c)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.dests = append(s.dests, dest)
	s.mu.Unlock()
	target := dest
	if s.Resolve != nil {
		target = s.Resolve(dest)
	}
	up, err := net.Dial("tcp", target)
	if err != nil {
		c.Write(reply(repFailure))
		return
	}
	defer up.Close()
	if _, err := c.Write(reply(repSuccess)); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, c); closeWrite(up); done <- struct{}{} }()
	go func() { io.Copy(c, up); closeWrite(c); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}

// negotiate runs the method selection and reads the CONNECT request.
func (s *Server) negotiate(c net.Conn) (string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return "", err
	}
	if hdr[0] != version {
		return "", errors.New("not socks5")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", err
	}
	ok := false
	for _, m := range methods {
		if m == methodNoAuth {
			ok = true
		}
	}
	if !ok {
		c.Write([]byte{version, methodNone})
		return "", errors.New("no acceptable method")
	}
	if _, err := c.Write([]byte{version, methodNoAuth}); err != nil {
		return "", err
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return "", err
	}
	if req[1] != cmdConnect {
		c.Write(reply(repCmdNotSupp))
		return "", errors.New("not CONNECT")
	}
	var host string
	switch req[3] {
	case atypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case atypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case atypDomain:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return "", err
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return "", err
		}
		host = string(name)
	default:
		c.Write(reply(repAtypNotSupp))
		return "", errors.New("bad atyp")
	}
	var port [2]byte
	if _, err := io.ReadFull(c, port[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:])))), nil
}

// reply builds a response with a zero IPv4 bind address.
func reply(rep byte) []byte {
	return []byte{version, rep, reserved, atypIPv4, 0, 0, 0, 0, 0, 0}
}

// String implements fmt.Stringer.
func (s *Server) String() string { return fmt.Sprintf("sockstest(%s)", s.Addr()) }
