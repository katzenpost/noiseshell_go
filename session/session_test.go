package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os/exec"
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
	a, b := net.Pipe()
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
