package forward

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/katzenpost/noiseshell_go/mux"
)

// socksConn is an accepted -D connection after the SOCKS5 handshake: the
// reply to CONNECT is deferred until the channel is open or refused.
type socksConn struct {
	net.Conn
}

// CloseWrite passes the half-close through to the accepted connection,
// which embedding the net.Conn interface would hide from Bridge.
func (s *socksConn) CloseWrite() error {
	if hc, ok := s.Conn.(halfCloser); ok {
		return hc.CloseWrite()
	}
	return s.Conn.Close()
}

// ErrSOCKS is a malformed or unsupported SOCKS5 exchange.
var ErrSOCKS = errors.New("forward: socks5")

// socksTarget runs the server side of a SOCKS5 CONNECT (RFC 1928, no
// authentication) and returns the requested destination. The reply is
// sent by granted or refuse once the channel's fate is known.
func socksTarget(c net.Conn) (string, uint32, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return "", 0, err
	}
	if hdr[0] != socksVersion {
		return "", 0, fmt.Errorf("%w: version %d", ErrSOCKS, hdr[0])
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", 0, err
	}
	noAuth := false
	for _, m := range methods {
		if m == socksNoAuth {
			noAuth = true
		}
	}
	if !noAuth {
		c.Write([]byte{socksVersion, socksNoAcceptable})
		return "", 0, fmt.Errorf("%w: no acceptable method", ErrSOCKS)
	}
	if _, err := c.Write([]byte{socksVersion, socksNoAuth}); err != nil {
		return "", 0, err
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return "", 0, err
	}
	if req[0] != socksVersion {
		return "", 0, fmt.Errorf("%w: request version %d", ErrSOCKS, req[0])
	}
	if req[1] != socksCmdConnect {
		socksReply(c, socksReplyCmdUnsupp)
		return "", 0, fmt.Errorf("%w: command %d", ErrSOCKS, req[1])
	}
	var host string
	switch req[3] {
	case socksAddrIPv4:
		var a [4]byte
		if _, err := io.ReadFull(c, a[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(a[:]).String()
	case socksAddrIPv6:
		var a [16]byte
		if _, err := io.ReadFull(c, a[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(a[:]).String()
	case socksAddrDomain:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return "", 0, err
		}
		d := make([]byte, int(n[0]))
		if _, err := io.ReadFull(c, d); err != nil {
			return "", 0, err
		}
		host = string(d)
	default:
		socksReply(c, socksReplyAddrUnsupp)
		return "", 0, fmt.Errorf("%w: address type %d", ErrSOCKS, req[3])
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		return "", 0, err
	}
	return host, uint32(binary.BigEndian.Uint16(p[:])), nil
}

// socksReply writes a CONNECT reply with an empty bound address.
func socksReply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{socksVersion, code, 0, socksAddrIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// granted tells the SOCKS client the connection is up.
func (s *socksConn) granted() error { return socksReply(s.Conn, socksReplySuccess) }

// refuse tells the SOCKS client why not: a server refusal of the channel
// is "not allowed by ruleset", anything else "general failure".
func (s *socksConn) refuse(err error) {
	code := byte(socksReplyFailure)
	var oe *mux.OpenError
	if errors.As(err, &oe) {
		code = socksReplyNotAllowed
		if strings.HasPrefix(oe.Msg, rejectConnect) {
			code = socksReplyRefused
		}
	}
	socksReply(s.Conn, code)
}

// socksListener wraps accepted connections as socksConn so serveLocal
// can send the deferred reply.
type socksListener struct {
	net.Listener
}

func (l socksListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &socksConn{c}, nil
}
