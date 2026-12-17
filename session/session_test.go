package session

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/mux/inbandmux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/term"
	"github.com/katzenpost/noiseshell_go/transport"
)

var xxInst = protocol.Instance{Kind: protocol.KindNoise, NIKE: "x25519", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}

type pipeConn struct {
	net.Conn
}

func (p pipeConn) Caps() transport.Caps { return transport.Caps{RTTHint: time.Millisecond} }
func (p pipeConn) Binding() []byte      { return nil }
func (p pipeConn) RemoteAddr() string   { return "pipe" }

func static(t *testing.T) noise.StaticKey {
	t.Helper()
	k, err := keyfile.Generate(keyfile.KindNIKE, "x25519", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := agent.SoftKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pair returns a client mux and a server mux over net.Pipe, with a server
// goroutine that serves every session open with opts.
func pair(t *testing.T, opts ServerOptions) mux.Mux {
	t.Helper()
	return pairWrapped(t, opts, func(c net.Conn) net.Conn { return c })
}

// pairWrapped is pair with each side's conn wrapped (a slow transport).
func pairWrapped(t *testing.T, opts ServerOptions, wrap func(net.Conn) net.Conn) mux.Mux {
	t.Helper()
	opts = hermeticHome(t, opts)
	pa, pb := net.Pipe()
	a, b := wrap(pa), wrap(pb)
	ini, _ := noise.Initiator(xxInst, static(t), nil, nil)
	res, _ := noise.Responder(xxInst, static(t), nil)
	done := make(chan *noise.Session, 1)
	go func() {
		s, _, err := noise.Run(res, b, nil)
		if err != nil {
			t.Error(err)
		}
		done <- s
	}()
	si, _, err := noise.Run(ini, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	sr := <-done
	mc, ms := inbandmux.New(pipeConn{a}, si), inbandmux.New(pipeConn{b}, sr)
	t.Cleanup(func() { mc.Close(); ms.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		for {
			in, err := ms.Accept(ctx)
			if err != nil {
				return
			}
			go Serve(ctx, in, opts)
		}
	}()
	return mc
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestExecStdoutStderrExit(t *testing.T) {
	m := pair(t, ServerOptions{User: "u"})
	var out, errb bytes.Buffer
	code, err := Run(ctx(t), m, Request{Command: "echo out; echo err 1>&2; exit 3"}, Stdio{Stdout: &out, Stderr: &errb}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code != 3 || out.String() != "out\n" || errb.String() != "err\n" {
		t.Fatalf("code %d out %q err %q", code, out.String(), errb.String())
	}
	code, err = Run(ctx(t), m, Request{Command: "true"}, Stdio{}, nil)
	if err != nil || code != 0 {
		t.Fatalf("%d %v", code, err)
	}
}

func TestStdinRoundTripAndHalfClose(t *testing.T) {
	m := pair(t, ServerOptions{User: "u"})
	data := make([]byte, 10<<20)
	rand.Read(data)
	var out bytes.Buffer
	code, err := Run(ctx(t), m, Request{Command: "cat"}, Stdio{Stdin: bytes.NewReader(data), Stdout: &out}, nil)
	if err != nil || code != 0 {
		t.Fatalf("%d %v", code, err)
	}
	if !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("got %d bytes, want %d", out.Len(), len(data))
	}
	// Stdin EOF ends the remote's stdin: wc -c sees the whole input.
	out.Reset()
	code, err = Run(ctx(t), m, Request{Command: "wc -c"}, Stdio{Stdin: strings.NewReader("12345"), Stdout: &out}, nil)
	if err != nil || code != 0 || strings.TrimSpace(out.String()) != "5" {
		t.Fatalf("%d %v %q", code, err, out.String())
	}
}

func TestEnvAllowlist(t *testing.T) {
	m := pair(t, ServerOptions{User: "u", AcceptEnv: func(n string) bool { return n == "GIT_PROTOCOL" }})
	var out bytes.Buffer
	env := []channel.Env{{Name: "GIT_PROTOCOL", Value: "version=2"}, {Name: "LD_PRELOAD", Value: "/evil.so"}}
	code, err := Run(ctx(t), m, Request{Command: "echo \"$GIT_PROTOCOL/$LD_PRELOAD/$USER\"", Env: env}, Stdio{Stdout: &out}, nil)
	if err != nil || code != 0 {
		t.Fatalf("%d %v", code, err)
	}
	if out.String() != "version=2//u\n" {
		t.Fatalf("env %q", out.String())
	}
}

func TestExitSignal(t *testing.T) {
	m := pair(t, ServerOptions{User: "u"})
	code, err := Run(ctx(t), m, Request{Command: "kill -9 $$"}, Stdio{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code != ExitSignalBase+int(syscall.SIGKILL) {
		t.Fatalf("code %d", code)
	}
}

func TestShellWithoutPTY(t *testing.T) {
	m := pair(t, ServerOptions{User: "u", Shell: "/bin/sh"})
	var out bytes.Buffer
	code, err := Run(ctx(t), m, Request{}, Stdio{Stdin: strings.NewReader("echo from-shell\nexit 4\n"), Stdout: &out}, nil)
	if err != nil || code != 4 || out.String() != "from-shell\n" {
		t.Fatalf("%d %v %q", code, err, out.String())
	}
}

func TestRefusedAndSecondExec(t *testing.T) {
	m := pair(t, ServerOptions{User: "u", Shell: "/nonexistent/shell"})
	if _, err := Run(ctx(t), m, Request{Command: "true"}, Stdio{}, nil); !errors.Is(err, ErrRefused) {
		t.Fatalf("got %v", err)
	}
}

func TestClientCloseHangsUpChild(t *testing.T) {
	if _, err := exec.LookPath("sleep"); err != nil {
		t.Skip("no sleep")
	}
	m := pair(t, ServerOptions{User: "u"})
	c, cancel := context.WithCancel(context.Background())
	ch, err := m.Open(c, channel.TypeSession, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := channel.EncodeRequest(&channel.Exec{Command: "sleep 30; echo late"})
	if ok, _, err := ch.Request(c, channel.RequestExec, p); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	start := time.Now()
	ch.Close()
	cancel()
	// The server's Serve returns once the child is gone; a second command
	// on the connection proves the server is alive and did not wait 30 s.
	var out bytes.Buffer
	code, err := Run(ctx(t), m, Request{Command: "echo alive"}, Stdio{Stdout: &out}, nil)
	if err != nil || code != 0 || out.String() != "alive\n" {
		t.Fatalf("%d %v %q", code, err, out.String())
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("hangup took too long")
	}
	_ = io.EOF
}

// TestBackgroundChildDoesNotHoldExit: a background descendant that keeps
// the output pipes open does not hold back the exit report: once the
// shell has exited, output is awaited for OutputDrainGrace and then until
// it pauses.
func TestBackgroundChildDoesNotHoldExit(t *testing.T) {
	m := pair(t, ServerOptions{User: "u", Shell: "/bin/sh"})
	var out bytes.Buffer
	start := time.Now()
	code, err := Run(ctx(t), m, Request{Command: "sleep 100 & echo hi"}, Stdio{Stdout: &out}, nil)
	if err != nil || code != 0 || out.String() != "hi\n" {
		t.Fatalf("%d %v %q", code, err, out.String())
	}
	if d := time.Since(start); d > OutputDrainGrace+5*time.Second {
		t.Fatalf("exit reported after %v", d)
	}
}

// TestHangupReachesProcessGroup: when the client closes, SIGHUP goes to
// the command's process group, so a background child gets it too.
func TestHangupReachesProcessGroup(t *testing.T) {
	m := pair(t, ServerOptions{User: "u", Shell: "/bin/sh"})
	c, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := m.Open(c, channel.TypeSession, nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := "sleep 100 & echo $!; wait"
	p, _ := channel.EncodeRequest(&channel.Exec{Command: cmd})
	if ok, _, err := ch.Request(c, channel.RequestExec, p); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	line, err := bufio.NewReader(ch).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	ch.Close()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if syscall.Kill(pid, 0) == syscall.ESRCH {
			return // the background sleep died of SIGHUP
		}
		if time.Now().After(deadline) {
			t.Fatal("the background child never got SIGHUP")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestRunCancelled: cancelling Run's context while the remote command
// runs closes the channel and returns promptly; only the stdin copier,
// blocked reading a stdin that never delivers, remains until that read
// returns.
func TestRunCancelled(t *testing.T) {
	m := pair(t, ServerOptions{User: "u", Shell: "/bin/sh"})
	before := runtime.NumGoroutine()
	stdinR, stdinW := io.Pipe()
	c, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := Run(c, m, Request{Command: "sleep 30"}, Stdio{Stdin: stdinR, Stdout: io.Discard, Stderr: io.Discard}, nil)
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run ignored the cancelled context")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v", d)
	}
	// The stdin copier ends once its read returns.
	stdinW.Close()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+serverGoroutineSlack && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine() - before; n > serverGoroutineSlack {
		buf := make([]byte, 1<<20)
		t.Fatalf("%d goroutines left:\n%s", n, buf[:runtime.Stack(buf, true)])
	}
}

// serverGoroutineSlack allows for the hung-up server session, which ends
// after HangupGrace, still winding down.
const serverGoroutineSlack = 0

// A shell on a pty: the echo comes back as data, winch resizes the
// terminal, exit propagates.
func TestPTYShell(t *testing.T) {
	m := pair(t, ServerOptions{User: "u", Shell: "/bin/sh"})
	in, out := io.Pipe()
	var got bytes.Buffer
	resize := make(chan channel.Winch, 1)
	ptyReq := &channel.PTY{Term: "dumb", Cols: 80, Rows: 24, Modes: map[uint8]uint32{term.OpECHO: 1, term.OpICANON: 1, term.OpONLCR: 1}}
	done := make(chan int, 1)
	go func() {
		code, err := Run(ctx(t), m, Request{PTY: ptyReq, Resize: resize}, Stdio{Stdin: in, Stdout: &got}, nil)
		if err != nil {
			t.Error(err)
		}
		done <- code
	}()
	resize <- channel.Winch{Cols: 100, Rows: 40}
	// stty reports the size the winch set; the shell echoes the typed
	// line (ECHO on) and exits with the given status.
	time.Sleep(300 * time.Millisecond)
	out.Write([]byte("stty size; echo marker-$((40+2))\n"))
	time.Sleep(300 * time.Millisecond)
	out.Write([]byte("exit 6\n"))
	code := <-done
	s := got.String()
	if code != 6 {
		t.Fatalf("code %d output %q", code, s)
	}
	if !strings.Contains(s, "40 100") || !strings.Contains(s, "marker-42") || !strings.Contains(s, "exit 6") {
		t.Fatalf("output %q", s)
	}
	// winch before a pty exists and a pty of zero size are refused.
	ch, err := m.Open(ctx(t), channel.TypeSession, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	p, _ := channel.EncodeRequest(&channel.Winch{Cols: 1, Rows: 1})
	if ok, _, err := ch.Request(ctx(t), channel.RequestWinch, p); err != nil || ok {
		t.Fatalf("winch before pty: %v %v", ok, err)
	}
	p, _ = channel.EncodeRequest(&channel.PTY{Term: "dumb"})
	if ok, _, err := ch.Request(ctx(t), channel.RequestPTY, p); err != nil || ok {
		t.Fatalf("pty with zero size accepted: %v %v", ok, err)
	}
}

// TestPTYHangupReachesProcessGroup: on a pty the command is the session
// leader (Setsid), so its pid is its process group; the client's close
// hangs up the whole group, background children included.
func TestPTYHangupReachesProcessGroup(t *testing.T) {
	m := pair(t, ServerOptions{User: "u", Shell: "/bin/sh"})
	c, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := m.Open(c, channel.TypeSession, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := channel.EncodeRequest(&channel.PTY{Term: "dumb", Cols: 80, Rows: 24})
	if ok, _, err := ch.Request(c, channel.RequestPTY, p); err != nil || !ok {
		t.Fatalf("pty: %v %v", ok, err)
	}
	p, _ = channel.EncodeRequest(&channel.Exec{Command: "sleep 100 & echo pid=$!; wait"})
	if ok, _, err := ch.Request(c, channel.RequestExec, p); err != nil || !ok {
		t.Fatalf("exec: %v %v", ok, err)
	}
	r := bufio.NewReader(ch)
	pid := 0
	for pid == 0 {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if i := strings.Index(line, "pid="); i >= 0 {
			pid, _ = strconv.Atoi(strings.TrimSpace(line[i+4:]))
		}
	}
	ch.Close()
	deadline := time.Now().Add(10 * time.Second)
	for syscall.Kill(pid, 0) != syscall.ESRCH {
		if time.Now().After(deadline) {
			syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("the background child on the pty never got SIGHUP")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
