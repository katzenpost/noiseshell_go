package quic

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
)

// failingSocket is a UDP socket whose sends fail with errno while it is
// set, as sendto(2) does on a host that has lost its route to the peer.
type failingSocket struct {
	*net.UDPConn
	errno atomic.Uintptr // a syscall.Errno; 0 sends
}

func (s *failingSocket) err(addr net.Addr) error {
	e := syscall.Errno(s.errno.Load())
	if e == 0 {
		return nil
	}
	return &net.OpError{Op: "write", Net: "udp", Source: s.LocalAddr(), Addr: addr, Err: os.NewSyscallError("sendmsg", e)}
}

func (s *failingSocket) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if err := s.err(addr); err != nil {
		return 0, 0, err
	}
	return s.UDPConn.WriteMsgUDP(b, oob, addr)
}

func (s *failingSocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	if err := s.err(addr); err != nil {
		return 0, err
	}
	return s.UDPConn.WriteTo(b, addr)
}

func newFailingSocket(t *testing.T) *failingSocket {
	t.Helper()
	udp, err := net.ListenUDP(networkUDP, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return &failingSocket{UDPConn: udp}
}

// TestNoRouteIsLoss: a client whose route to the server goes away (every
// send on its socket fails with EHOSTUNREACH) keeps its connection, which
// used to end on the first failed send, and once a route is back the
// heartbeat's migration onto a fresh socket carries the streams on, the
// old socket never sending again.
func TestNoRouteIsLoss(t *testing.T) {
	str, err := New(transport.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	l, err := str.Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan transport.Conn, 1)
	go func() {
		s, err := l.Accept(ctx)
		if err != nil {
			t.Error(err)
		}
		accepted <- s
	}()
	raddr, err := net.ResolveUDPAddr(networkUDP, l.Addr())
	if err != nil {
		t.Fatal(err)
	}
	sock := newFailingSocket(t)
	c, err := str.(*Transport).dialFrom(ctx, sock, raddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sc := <-accepted
	if sc == nil {
		t.FailNow()
	}
	s := sc.(*Conn)
	defer s.Close()
	echoOnce(t, c, s, []byte("before"), 5*time.Second)

	sock.errno.Store(uintptr(syscall.EHOSTUNREACH))
	if _, err := c.Write([]byte("lost")); err != nil {
		t.Fatalf("client write with no route: %v", err)
	}
	// Retransmissions of the write fail too, at shorter and shorter
	// intervals on loopback; any of them used to end the connection.
	time.Sleep(time.Second)
	if err := context.Cause(c.qc.Context()); err != nil {
		t.Fatalf("client connection ended by a send with no route: %v", err)
	}

	if _, err := roamUntil(ctx, c, time.Second); err != nil {
		t.Fatalf("migrating once a route is back: %v", err)
	}
	got := make([]byte, len("lost"))
	s.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := s.Read(got); err != nil || string(got) != "lost" {
		t.Fatalf("server read %q, %v; want the write made with no route", got, err)
	}
	s.SetDeadline(time.Time{})
	echoOnce(t, c, s, []byte("after"), 10*time.Second)
}

// TestLossySocketErrors: on a tolerant socket the sends that fail for
// want of a route are reported as sent; others, EMSGSIZE (quic-go's path
// MTU discovery reads it) among them, are passed on, and so is every
// error before the socket is tolerant.
func TestLossySocketErrors(t *testing.T) {
	sock := newFailingSocket(t)
	defer sock.Close()
	to := sock.LocalAddr().(*net.UDPAddr)
	for _, tolerant := range []bool{true, false} {
		ls := newQUICTransport(sock, tolerant).Conn.(*lossySocket)
		for _, tc := range []struct {
			errno   syscall.Errno
			noRoute bool
		}{
			{syscall.EHOSTUNREACH, true},
			{syscall.ENETUNREACH, true},
			{syscall.ENETDOWN, true},
			{syscall.EADDRNOTAVAIL, true},
			{syscall.EMSGSIZE, false},
			{syscall.EACCES, false},
			{syscall.EBADF, false},
		} {
			lost := tolerant && tc.noRoute
			sock.errno.Store(uintptr(tc.errno))
			n, oobn, err := ls.WriteMsgUDP([]byte("data"), []byte("oob"), to)
			if lost {
				if err != nil || n != 4 || oobn != 3 {
					t.Errorf("tolerant %v, %v: WriteMsgUDP = %d, %d, %v; want reported sent", tolerant, tc.errno, n, oobn, err)
				}
			} else if !errors.Is(err, tc.errno) {
				t.Errorf("tolerant %v, %v: WriteMsgUDP error %v, want it passed on", tolerant, tc.errno, err)
			}
			n, err = ls.WriteTo([]byte("data"), to)
			if lost {
				if err != nil || n != 4 {
					t.Errorf("tolerant %v, %v: WriteTo = %d, %v; want reported sent", tolerant, tc.errno, n, err)
				}
			} else if !errors.Is(err, tc.errno) {
				t.Errorf("tolerant %v, %v: WriteTo error %v, want it passed on", tolerant, tc.errno, err)
			}
		}
	}
}

// TestDialNoRouteFailsFast: a client with no route to the server at all
// fails its dial with the send error, at once, as before sends with no
// route counted as loss; it does not wait out HandshakeIdleTimeout.
func TestDialNoRouteFailsFast(t *testing.T) {
	str, err := New(transport.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*HandshakeIdleTimeout)
	defer cancel()
	l, err := str.Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	raddr, err := net.ResolveUDPAddr(networkUDP, l.Addr())
	if err != nil {
		t.Fatal(err)
	}
	sock := newFailingSocket(t)
	sock.errno.Store(uintptr(syscall.EHOSTUNREACH))
	start := time.Now()
	c, err := str.(*Transport).dialFrom(ctx, sock, raddr)
	if err == nil {
		c.Close()
		t.Fatal("dial succeeded with no route")
	}
	if d := time.Since(start); d > HandshakeIdleTimeout/2 {
		t.Fatalf("dial with no route failed after %v: %v", d, err)
	}
	if !strings.Contains(err.Error(), syscall.EHOSTUNREACH.Error()) {
		t.Fatalf("dial with no route failed with %v, want the send error", err)
	}
}
