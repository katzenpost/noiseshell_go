package session

import (
	"context"
	"io"
	"time"

	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/predict"
)

// PingInterval is how often a predicting client measures the round trip
// with a ping (mosh's ACK_INTERVAL, its heartbeat).
const PingInterval = 3 * time.Second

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

// tickPredictions re-checks pending predictions every
// predict.TickInterval and feeds ping round trips into the estimate
// every PingInterval, until stop.
func tickPredictions(ctx context.Context, m mux.Mux, pt *predict.Terminal, stop <-chan struct{}) {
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
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-tick.C:
			pt.Tick()
		case d := <-rtt:
			pt.RTTSample(d)
		case <-next:
			next = time.After(PingInterval)
			go ping()
		}
	}
}
