package e2e

import (
	"bytes"
	"context"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
)

// echoServer echoes until the peer half-closes, then half-closes too, so a
// client that half-closes and reads to EOF proves both directions of the
// half-close propagate through the forward.
func echoServer(t *testing.T) (addr string, port string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.(*net.TCPConn).CloseWrite()
				time.Sleep(50 * time.Millisecond)
				c.Close()
			}()
		}
	}()
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return l.Addr().String(), port
}

// freePort reserves and releases a loopback port.
func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	return port
}

// roundTrip connects to addr, writes payload, half-closes and expects the
// echo followed by EOF.
func roundTrip(t *testing.T, addr string, payload []byte) {
	t.Helper()
	var c net.Conn
	var err error
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if c, err = net.DialTimeout("tcp", addr, time.Second); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	go func() {
		c.Write(payload)
		c.(*net.TCPConn).CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("echo through %s: %d of %d bytes, %v", addr, len(got), len(payload), err)
	}
}

// socksConnect does a SOCKS5 CONNECT through proxy to host:port.
func socksConnect(t *testing.T, proxy, host string, port string) net.Conn {
	t.Helper()
	p, _ := strconv.Atoi(port)
	var c net.Conn
	var err error
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if c, err = net.DialTimeout("tcp", proxy, time.Second); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(30 * time.Second))
	c.Write([]byte{5, 1, 0})
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[1] != 0 {
		t.Fatalf("socks method: %v %v", hdr, err)
	}
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = append(req, byte(p>>8), byte(p))
	c.Write(req)
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0 {
		t.Fatalf("socks connect: %v %v", rep, err)
	}
	return c
}

// startForwarding runs noisesh -N with the given flags and returns a stop
// function; the forwards are up once the process has connected, which the
// callers' dial retries absorb.
func (f *fixture) startForwarding(args ...string) (stop func(), out *bytes.Buffer) {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bins.noisesh, append([]string{"-N", "-o", "ControlMaster=no"}, args...)...)
	cmd.Env = xdgEnv(f.clientCfg, f.clientDat)
	out = &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		f.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	stop = func() {
		cancel()
		<-done
	}
	f.t.Cleanup(stop)
	return stop, out
}

// TestForwarding: -L to a local echo server, -R back to the client, -D with
// a SOCKS5 client, over quic (nativemux) and tcp (inbandmux), with
// half-close propagation on every path.
func TestForwarding(t *testing.T) {
	for _, tr := range []string{transport.NameQUIC, transport.NameTCP} {
		t.Run(tr, func(t *testing.T) {
			f := start(t, tr, classical)
			echo, echoPort := echoServer(t)
			lport, rport, dport := freePort(t), freePort(t), freePort(t)
			// The server connects to the echo server on the client's
			// behalf (-L), the client connects to it on the server's
			// behalf (-R), and a SOCKS5 CONNECT names it (-D).
			_, out := f.startForwarding("-L", lport+":127.0.0.1:"+echoPort, "-R", rport+":127.0.0.1:"+echoPort, "-D", dport, f.dest())
			payload := bytes.Repeat([]byte("forward me "), 200000)
			roundTrip(t, "127.0.0.1:"+lport, payload)
			roundTrip(t, "127.0.0.1:"+rport, payload)
			c := socksConnect(t, "127.0.0.1:"+dport, "127.0.0.1", echoPort)
			go func() {
				c.Write(payload)
				c.(*net.TCPConn).CloseWrite()
			}()
			got, err := io.ReadAll(c)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("socks echo: %d bytes %v", len(got), err)
			}
			c.Close()
			// Two connections at once through the same -L.
			done := make(chan struct{}, 2)
			for i := 0; i < 2; i++ {
				go func() {
					roundTrip(t, "127.0.0.1:"+lport, payload[:100000])
					done <- struct{}{}
				}()
			}
			<-done
			<-done
			_ = echo
			if s := out.String(); strings.Contains(s, "level=WARN") || strings.Contains(s, "level=ERROR") {
				t.Fatalf("client output:\n%s", s)
			}
		})
	}
}

// TestForwardingPolicy: a server that disallows forwarding refuses -L
// (channel refused: the local connection closes with no data) and -R (the
// client exits with an error); port 0 for -R gets an allocated port.
func TestForwardingPolicy(t *testing.T) {
	f := start(t, transport.NameTCP, classical)
	echo, echoPort := echoServer(t)
	_ = echo
	// -R 0: the server allocates; the client prints the port.
	_, out := f.startForwarding("-R", "0:127.0.0.1:"+echoPort, f.dest())
	var port string
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && port == "" {
		if _, rest, ok := strings.Cut(out.String(), "Allocated port "); ok {
			port = strings.Fields(rest)[0]
		}
		time.Sleep(50 * time.Millisecond)
	}
	if port == "" {
		t.Fatalf("no allocated port in %q", out.String())
	}
	roundTrip(t, "127.0.0.1:"+port, []byte("allocated"))

	denied := startWith(t, startOptions{transport: transport.NameTCP, proto: classical, noPrivsep: !privsepRunnable(), fileToml: "\n[forwarding]\nallow_local = false\nallow_remote = false\n"})
	lport := freePort(t)
	denied.startForwarding("-L", lport+":127.0.0.1:"+echoPort, denied.dest())
	var c net.Conn
	var err error
	deadline = time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if c, err = net.DialTimeout("tcp", "127.0.0.1:"+lport, time.Second); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("denied -L delivered data: %d %v", n, err)
	}
	c.Close()
	r := denied.noisesh(nil, "-N", "-o", "ControlMaster=no", "-R", "0:127.0.0.1:"+echoPort, denied.dest())
	if r.code != 255 || !strings.Contains(string(r.stderr), "refused") {
		t.Fatalf("denied -R: %d %q", r.code, r.stderr)
	}
}
