package quic

import (
	"errors"
	"net"
	"sync/atomic"
	"syscall"

	quicgo "github.com/quic-go/quic-go"
)

// udpSocket is what quic-go uses of a *net.UDPConn: with all of it, it
// keeps its batched reads, ECN and packet info.
type udpSocket interface {
	net.Conn
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
	ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
}

var _ udpSocket = (*net.UDPConn)(nil)

// lossySocket is a QUIC transport's UDP socket, whose sends that fail
// because the host has, for now, no route to the peer count as sent: the
// datagram is lost, as it would be a hop further on. quic-go ends a
// connection on any send error but EMSGSIZE, and a laptop changing
// networks passes through these (the default route deleted and added
// again, the routed interface unplugged or its address gone); a
// connection that outlives them recovers by retransmission or by the
// client's next migration once a route is back. mosh's Connection::send
// does the same: it notes the error and carries on. Every other error
// still ends the connection.
type lossySocket struct {
	udpSocket
	// tolerant is set while a lost route counts as loss: from the start
	// on a listener's socket and a migration's, and on a dialed one from
	// the end of the handshake, so a client with no route at all still
	// fails at once rather than after HandshakeIdleTimeout.
	tolerant atomic.Bool
}

// newQUICTransport serves QUIC on s through a lossySocket, tolerant from
// the start or not.
func newQUICTransport(s udpSocket, tolerant bool) *quicgo.Transport {
	ls := &lossySocket{udpSocket: s}
	ls.tolerant.Store(tolerant)
	return &quicgo.Transport{Conn: ls}
}

// tolerate makes a lost route count as loss on qt's socket from now on.
func tolerate(qt *quicgo.Transport) {
	qt.Conn.(*lossySocket).tolerant.Store(true)
}

// lost reports whether err, from a send, is to count as a lost datagram.
func (s *lossySocket) lost(err error) bool {
	return err != nil && s.tolerant.Load() && noRoute(err)
}

// noRoute reports whether err is a send error that only says the peer is
// unreachable from here for now.
func noRoute(err error) bool {
	return errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.EADDRNOTAVAIL)
}

// WriteMsgUDP is quic-go's send on a socket with ancillary data.
func (s *lossySocket) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	n, oobn, err := s.udpSocket.WriteMsgUDP(b, oob, addr)
	if s.lost(err) {
		return len(b), len(oob), nil
	}
	return n, oobn, err
}

// WriteTo is quic-go's send where ancillary data is not used.
func (s *lossySocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := s.udpSocket.WriteTo(b, addr)
	if s.lost(err) {
		return len(b), nil
	}
	return n, err
}
