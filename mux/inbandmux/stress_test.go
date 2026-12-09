package inbandmux

import (
	"context"
	"io"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
)

// Stress tests for the races between local and peer channel lifecycle
// events. Run them with -race -count=20.

const stressRounds = 40

// healthy checks both muxes still work (a ping each way) and, once the
// close handshakes settle, hold no channels.
func healthy(t *testing.T, a, b *Mux) {
	t.Helper()
	for _, m := range []*Mux{a, b} {
		cx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := m.Ping(cx)
		cancel()
		if err != nil {
			t.Fatalf("mux failed: %v", err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		a.mu.Lock()
		na := len(a.channels)
		a.mu.Unlock()
		b.mu.Lock()
		nb := len(b.channels)
		b.mu.Unlock()
		if na == 0 && nb == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("channels leaked: %d and %d still registered", na, nb)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// acceptAll accepts every open on m, closing each channel after the
// given handler returns.
func acceptAll(m *Mux, handle func(*channel)) {
	go func() {
		for {
			in, err := m.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				time.Sleep(time.Duration(rand.IntN(3)) * time.Millisecond)
				ch, err := in.Accept()
				if err != nil {
					return
				}
				handle(ch.(*channel))
				ch.Close()
			}()
		}
	}()
}

func fastPair(t *testing.T) (*Mux, *Mux) {
	ma, mb, _, _ := pair(t, transport.Caps{})
	for _, m := range []*Mux{ma, mb} {
		m.collectionDelay = 0
	}
	return ma, mb
}

// TestStressOpenCancelledLateOpenOK: an Open whose context ends around
// the time the open_ok arrives must leave no channel behind on either side
// and must not fail the connection.
func TestStressOpenCancelledLateOpenOK(t *testing.T) {
	a, b := fastPair(t)
	acceptAll(b, func(ch *channel) { io.Copy(io.Discard, ch) })
	var wg sync.WaitGroup
	for range stressRounds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cx, cancel := context.WithTimeout(context.Background(), time.Duration(rand.IntN(3000))*time.Microsecond)
			defer cancel()
			if ch, err := a.Open(cx, "session", nil); err == nil {
				ch.Close()
			}
		}()
	}
	wg.Wait()
	healthy(t, a, b)
}

// TestStressCloseRace: both sides close the same channel at once.
func TestStressCloseRace(t *testing.T) {
	a, b := fastPair(t)
	peer := make(chan *channel, stressRounds)
	acceptAll(b, func(ch *channel) { peer <- ch; <-make(chan struct{}) })
	for range stressRounds {
		ca, err := a.Open(context.Background(), "session", nil)
		if err != nil {
			t.Fatal(err)
		}
		cb := <-peer
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); ca.Close() }()
		go func() { defer wg.Done(); cb.Close() }()
		wg.Wait()
	}
	healthy(t, a, b)
}

// TestStressRequestCancelledLateReply: requests whose context ends before
// the reply arrives, and replies sent after the replier closed the channel.
func TestStressRequestCancelledLateReply(t *testing.T) {
	a, b := fastPair(t)
	acceptAll(b, func(ch *channel) {
		for req := range ch.Requests() {
			go func() {
				time.Sleep(time.Duration(rand.IntN(2000)) * time.Microsecond)
				req.Reply(true, nil)
			}()
			if rand.IntN(4) == 0 {
				return // closes the channel with replies still to come
			}
		}
	})
	var wg sync.WaitGroup
	for range stressRounds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ch, err := a.Open(context.Background(), "session", nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer ch.Close()
			for range 8 {
				cx, cancel := context.WithTimeout(context.Background(), time.Duration(rand.IntN(2000))*time.Microsecond)
				ch.Request(cx, "x", nil)
				cancel()
			}
		}()
	}
	wg.Wait()
	time.Sleep(10 * time.Millisecond) // let late replies land
	healthy(t, a, b)
}

// TestStressCreditRacingClose: data flows (so credit flows back) while the
// channel is closed from either side.
func TestStressCreditRacingClose(t *testing.T) {
	a, b := fastPair(t)
	a.window, b.window = 4096, 4096
	acceptAll(b, func(ch *channel) {
		buf := make([]byte, 512)
		for i := rand.IntN(20); i > 0; i-- {
			if _, err := ch.Read(buf); err != nil {
				return
			}
		}
	})
	var wg sync.WaitGroup
	for range stressRounds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ch, err := a.Open(context.Background(), "session", nil)
			if err != nil {
				t.Error(err)
				return
			}
			go func() {
				time.Sleep(time.Duration(rand.IntN(3000)) * time.Microsecond)
				ch.Close()
			}()
			buf := make([]byte, 700)
			for {
				if _, err := ch.Write(buf); err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	healthy(t, a, b)
}

// TestStressFailWhileDispatching: the connection fails (local Close)
// while the peer's requests are being dispatched into the channel's
// request queue, which failLocked closes.
func TestStressFailWhileDispatching(t *testing.T) {
	for range stressRounds {
		a, b := fastPair(t)
		peer := make(chan *channel, 1)
		acceptAll(b, func(ch *channel) { peer <- ch; <-make(chan struct{}) })
		ca, err := a.Open(context.Background(), "session", nil)
		if err != nil {
			t.Fatal(err)
		}
		cb := <-peer
		go func() {
			for range ca.Requests() {
			}
		}()
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				cx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
				cb.Request(cx, "x", nil)
				cancel()
			}()
		}
		time.Sleep(time.Duration(rand.IntN(500)) * time.Microsecond)
		a.Close()
		wg.Wait()
	}
}
