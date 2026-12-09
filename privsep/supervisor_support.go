package privsep

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"

	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/tcp"
)

// boundAddr reads a bound socket's local address so the broker can print
// the banner without serving on the socket itself (the transport does
// that). The spelling matches each transport's Listener.Addr: a bare
// host:port for quic, a scheme-prefixed address for tcp and unix.
func boundAddr(name string, f *os.File) (string, error) {
	sa, err := unix.Getsockname(int(f.Fd()))
	if err != nil {
		return "", fmt.Errorf("privsep: getsockname: %w", err)
	}
	switch a := sa.(type) {
	case *unix.SockaddrInet4:
		addr := net.JoinHostPort(net.IP(a.Addr[:]).String(), fmt.Sprint(a.Port))
		if name == transport.NameQUIC {
			return addr, nil
		}
		return tcp.SchemeTCP + addr, nil
	case *unix.SockaddrInet6:
		addr := net.JoinHostPort(net.IP(a.Addr[:]).String(), fmt.Sprint(a.Port))
		if name == transport.NameQUIC {
			return addr, nil
		}
		return tcp.SchemeTCP + addr, nil
	case *unix.SockaddrUnix:
		return tcp.SchemeUnix + a.Name, nil
	}
	return "", fmt.Errorf("privsep: unexpected listener address %T", sa)
}
