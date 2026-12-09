package filemode

import (
	"bytes"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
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

// pipeConn is a transport.Conn over one end of net.Pipe.
type pipeConn struct {
	net.Conn
}

func (p *pipeConn) Caps() transport.Caps { return transport.Caps{RTTHint: time.Millisecond} }
func (p *pipeConn) Binding() []byte      { return nil }
func (p *pipeConn) RemoteAddr() string   { return "pipe" }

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

// muxPair runs an XX handshake over net.Pipe and returns two inbandmuxes:
// the file protocol under the credit windows and record batching of the
// real multiplexer, not a bare pipe.
func muxPair(t *testing.T) (mux.Mux, mux.Mux) {
	t.Helper()
	a, b := net.Pipe()
	ca, cb := &pipeConn{a}, &pipeConn{b}
	ini, err := noise.Initiator(xxInst, static(t), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := noise.Responder(xxInst, static(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan *noise.Session, 1)
	go func() {
		s, _, err := noise.Run(res, cb, nil)
		if err != nil {
			t.Error(err)
		}
		done <- s
	}()
	si, _, err := noise.Run(ini, ca, nil)
	if err != nil {
		t.Fatal(err)
	}
	sr := <-done
	ma, mb := inbandmux.New(ca, si), inbandmux.New(cb, sr)
	t.Cleanup(func() { ma.Close(); mb.Close() })
	return ma, mb
}

// TestOverInbandmux moves a file each way through the in-band multiplexer,
// where the pipelined writes exceed the credit window.
func TestOverInbandmux(t *testing.T) {
	ma, mb := muxPair(t)
	root := t.TempDir()
	rf, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()
	cx := ctx(t)
	go func() {
		in, err := mb.Accept(cx)
		if err != nil {
			t.Error(err)
			return
		}
		ch, err := in.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		Serve(cx, ch, Options{Root: rf})
	}()
	ch, err := ma.Open(cx, channel.TypeFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(cx, ch)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	local := t.TempDir()
	big := make([]byte, 10<<20)
	rand.Read(big)
	src := filepath.Join(local, "big.bin")
	os.WriteFile(src, big, 0o644)
	if err := c.Put(cx, src, []string{"big.bin"}, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "big.bin")); !bytes.Equal(got, big) {
		t.Fatal("put differs")
	}
	if err := c.Get(cx, []string{"big.bin"}, filepath.Join(local, "back"), nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(local, "back")); !bytes.Equal(got, big) {
		t.Fatal("get differs")
	}
}
