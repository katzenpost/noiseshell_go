package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"

	"github.com/katzenpost/noiseshell_go/transport"
)

// Bridge drives the transport side of the relay: it moves bytes between
// the real connection and the socketpair until either end closes, then
// closes both. framed must match the session side's Conn: true for a
// transport.Multiplexed connection (quic), false for a bare stream.
func Bridge(ctx context.Context, real transport.Conn, sp *os.File, framed bool) error {
	if !framed {
		return bridgePlain(real, sp)
	}
	return bridgeFramed(ctx, real, sp)
}

// bridgePlain copies a bare stream both ways.
func bridgePlain(real transport.Conn, sp *os.File) error {
	defer real.Close()
	defer sp.Close()
	done := make(chan struct{}, 2)
	go func() { io.Copy(sp, real); done <- struct{}{} }()
	go func() { io.Copy(real, sp); done <- struct{}{} }()
	<-done
	return nil
}

// bridgeFramed splices a multiplexed connection to the framed socketpair.
func bridgeFramed(ctx context.Context, real transport.Conn, sp *os.File) error {
	mx, ok := real.(transport.Multiplexed)
	if !ok {
		sp.Close()
		return errors.New("relay: transport is not multiplexed")
	}
	f := newFramed(sp, real.Caps())
	defer real.Close()
	defer f.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-f.closed:
		case <-ctx.Done():
		}
		real.Close()
	}()

	var wg sync.WaitGroup
	// A session-side open: open a real stream, answer with its id, splice.
	// The splice ends on its own when either side closes, so it is not
	// tracked by wg.
	f.mu.Lock()
	f.onOpenRequest = func(token uint64) {
		s, err := mx.OpenStream(ctx)
		if err != nil {
			f.fw.write(token, flagOpenReply, nil)
			return
		}
		fs, err := f.registerStream(s.ID())
		if err != nil {
			s.Close()
			f.fw.write(token, flagOpenReply, nil)
			return
		}
		var id [openReplySize]byte
		binary.BigEndian.PutUint64(id[:], s.ID())
		if err := f.fw.write(token, flagOpenReply, id[:]); err != nil {
			s.Close()
			return
		}
		spliceStream(s, fs)
	}
	f.mu.Unlock()
	// Control stream: the real connection's own Read/Write is stream 0.
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(f.ctrl, real); f.ctrl.CloseWrite() }()
	go func() { defer wg.Done(); io.Copy(real, f.ctrl) }()

	// Every client-opened stream becomes a framed stream of the same id.
	for {
		s, err := mx.AcceptStream(ctx)
		if err != nil {
			break
		}
		fs, err := f.openWithID(s.ID())
		if err != nil {
			s.Close()
			continue
		}
		wg.Add(1)
		go func(real transport.Stream, fs *stream) {
			defer wg.Done()
			spliceStream(real, fs)
		}(s, fs)
	}
	f.Close()
	real.Close()
	wg.Wait()
	return nil
}

// spliceStream copies one real stream and its framed counterpart both ways,
// turning each EOF into a fin and each other error into a reset.
func spliceStream(real transport.Stream, fs *stream) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(fs, real) // network -> relay
		if err == nil || errors.Is(err, io.EOF) {
			fs.CloseWrite()
		} else {
			fs.Close()
		}
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(real, fs) // relay -> network
		if err == nil || errors.Is(err, io.EOF) {
			real.CloseWrite()
		} else {
			real.Close()
		}
	}()
	wg.Wait()
	real.Close()
	fs.Close()
}
