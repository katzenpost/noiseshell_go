package inbandmux

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/transport"
)

const (
	floodPerRecord = 4000
	floodTimeout   = 10 * time.Second
)

// A peer that sends pings and never reads cannot make the mux queue
// pongs without bound: past MaxQueuedControl the mux fails with
// ErrProtocol.
func TestPingFloodFailsMux(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	ini, _ := noise.Initiator(xxInst, static(t), nil, nil)
	res, _ := noise.Responder(xxInst, static(t), nil)
	done := make(chan *noise.Session, 1)
	go func() { s, _, _ := noise.Run(res, b, nil); done <- s }()
	si, _, err := noise.Run(ini, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := New(&pipeConn{Conn: a, caps: transport.Caps{RTTHint: time.Millisecond}}, si)
	defer m.Close()
	sr := <-done
	ping, _ := frame.Marshal(&frame.Ping{})
	items := make([][]byte, floodPerRecord)
	for i := range items {
		items[i] = ping
	}
	go func() {
		for r := 0; r*floodPerRecord <= 2*MaxQueuedControl; r++ {
			ct, err := sr.Send.Encrypt(nil, nil, frame.EncodeBatch(items))
			if err != nil || noise.WriteRecord(b, ct) != nil {
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), floodTimeout)
	defer cancel()
	if _, err := m.Accept(ctx); !errors.Is(err, mux.ErrProtocol) {
		t.Fatalf("Accept = %v, want the mux failed with ErrProtocol", err)
	}
	m.mu.Lock()
	n := len(m.ctrl)
	m.mu.Unlock()
	if n > MaxQueuedControl {
		t.Fatalf("%d control frames queued, cap %d", n, MaxQueuedControl)
	}
}
