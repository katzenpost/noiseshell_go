package session

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/quic"
)

// A session over QUIC survives the client moving to new loopback sockets
// twice in the middle of a transfer: cat returns every byte and the exit
// status arrives (phase 5c).
func TestSessionSurvivesMigration(t *testing.T) {
	m, c := pairOverConn(t, transport.NameQUIC, ServerOptions{User: "u", Shell: "/bin/sh"})
	qc := c.(*quic.Conn)
	const total, chunk = 4 << 20, 32 << 10
	src := make([]byte, total)
	rand.Read(src)
	in, keys := io.Pipe()
	var out bytes.Buffer
	done := make(chan int, 1)
	go func() {
		code, err := Run(ctx(t), m, Request{Command: "cat; exit 7"}, Stdio{Stdin: in, Stdout: &out}, nil)
		if err != nil {
			t.Error(err)
		}
		done <- code
	}()
	addrs := map[string]bool{qc.LocalAddr(): true}
	for off := 0; off < total; off += chunk {
		if _, err := keys.Write(src[off : off+chunk]); err != nil {
			t.Fatal(err)
		}
		if off == total/4 || off == total/2 {
			if err := qc.Migrate(ctx(t), "127.0.0.1:0"); err != nil {
				t.Fatalf("migrate at %d: %v", off, err)
			}
			addrs[qc.LocalAddr()] = true
		}
	}
	keys.Close()
	if code := <-done; code != 7 {
		t.Fatalf("exit %d", code)
	}
	if !bytes.Equal(out.Bytes(), src) {
		t.Fatalf("got %d of %d bytes intact", out.Len(), total)
	}
	if len(addrs) != 3 {
		t.Fatalf("local addresses %v", addrs)
	}
}
