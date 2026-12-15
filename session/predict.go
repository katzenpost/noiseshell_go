package session

import (
	"context"
	"io"
	"log/slog"
	"time"

	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/predict"
)

// PingInterval is how often a predicting client measures the round trip
// with a ping (mosh's ACK_INTERVAL, its heartbeat).
const PingInterval = 3 * time.Second

// PortHopInterval: a client that has heard nothing from the server for
// this long moves its connection to a new socket, and again after as long
// (mosh's PORT_HOP_INTERVAL).
const PortHopInterval = 10 * time.Second

// copyPredicted writes the channel's output through pt, with the
// echo_ack markers at their place in the stream.
func copyPredicted(pt *predict.Terminal, ch mux.Channel) {
	buf := make([]byte, drainBuffer)
	for {
		n, ack, err := ch.ReadEchoAck(buf)
		if n > 0 || ack > 0 {
			if werr := pt.Output(buf[:n], ack); werr != nil {
				io.Copy(io.Discard, ch)
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// copyInput predicts each chunk of the user's input before it is sent.
func copyInput(pt *predict.Terminal, ch mux.Channel, in io.Reader) {
	buf := make([]byte, drainBuffer)
	for {
		n, err := in.Read(buf)
		if n > 0 {
			pt.Input(buf[:n])
			if _, werr := ch.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// heartbeat is mosh's client timer loop (phase 5b/5c): it re-checks
// pending predictions and the "last contact" banner every
// predict.TickInterval, pings the server every PingInterval (the
// round-trip estimate, and a sign of life when nothing else comes), and
// when the server has been silent for hop (PortHopInterval) calls roam,
// at most once per hop, to move the connection to a fresh socket (mosh
// hops ports the same way). It keeps trying for as long as the silence
// lasts, however long that is: there is no count of failed tries after
// which it gives up, so a client back from hours offline gets onto the
// connection again. It returns at stop.
func heartbeat(ctx context.Context, m mux.Mux, pt *predict.Terminal, roam func(context.Context) error, hop time.Duration, log *slog.Logger, stop <-chan struct{}) {
	tick := time.NewTicker(predict.TickInterval)
	defer tick.Stop()
	rtt := make(chan time.Duration, 1)
	ping := func() {
		start := time.Now()
		pctx, cancel := context.WithTimeout(ctx, PingInterval)
		defer cancel()
		if m.Ping(pctx) == nil {
			rtt <- time.Since(start)
		}
	}
	go ping()
	next := time.After(PingInterval)
	var lastHop time.Time
	hopping := make(chan struct{}, 1)
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-tick.C:
			pt.Tick()
			if roam != nil && pt.Silence() >= hop && time.Since(lastHop) >= hop {
				select {
				case hopping <- struct{}{}:
					lastHop = time.Now()
					go func() {
						defer func() { <-hopping }()
						rctx, cancel := context.WithTimeout(ctx, hop)
						defer cancel()
						if err := roam(rctx); err != nil {
							log.Debug("migrating the connection failed", "err", err)
						} else {
							log.Debug("migrated the connection to a new socket")
						}
					}()
				default:
				}
			}
		case d := <-rtt:
			pt.Heard()
			pt.RTTSample(d)
		case <-next:
			next = time.After(PingInterval)
			go ping()
		}
	}
}
