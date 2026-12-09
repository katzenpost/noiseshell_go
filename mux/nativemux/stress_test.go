package nativemux

import (
	"context"
	"io"
	"math/rand/v2"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Stress tests for nativemux close paths. Run with -race -count=50.

const stressRounds = 20

// settled checks both muxes still answer pings and, once close handshakes
// finish, hold no channels and no waiters.
func settled(t *testing.T, a, b *Mux) {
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
		na, nb := a.registered(), b.registered()
		if na == 0 && nb == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("channels leaked: %d and %d still registered", na, nb)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (m *Mux) registered() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.channels)
}

// noLeak runs fn on a fresh pair, closes both muxes and checks no mux or
// channel goroutine is left (quic-go's listener goroutines belong to the
// test's transport and end in its cleanup).
func noLeak(t *testing.T, fn func(a, b *Mux)) {
	t.Helper()
	a, b := pair(t)
	fn(a, b)
	settled(t, a, b)
	a.Close()
	b.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n, stacks := muxGoroutines()
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d mux goroutines left behind:\n%s", n, stacks)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// muxGoroutines counts goroutines running nativemux methods.
func muxGoroutines() (int, string) {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	n, out := 0, ""
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "nativemux.(*") && !strings.Contains(g, "nativemux.noLeak") && !strings.Contains(g, "nativemux.muxGoroutines") {
			n++
			out += g + "\n\n"
		}
	}
	return n, out
}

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

func TestStressAbandonedOpen(t *testing.T) {
	noLeak(t, func(a, b *Mux) {
		acceptAll(b, func(ch *channel) { io.Copy(io.Discard, ch) })
		var wg sync.WaitGroup
		for range stressRounds {
			wg.Add(1)
			go func() {
				defer wg.Done()
				cx, cancel := context.WithTimeout(context.Background(), time.Duration(rand.IntN(4000))*time.Microsecond)
				defer cancel()
				if ch, err := a.Open(cx, "session", nil); err == nil {
					ch.Close()
				}
			}()
		}
		wg.Wait()
	})
}

func TestStressCloseRace(t *testing.T) {
	noLeak(t, func(a, b *Mux) {
		peer := make(chan *channel, stressRounds)
		block := make(chan struct{})
		defer close(block)
		acceptAll(b, func(ch *channel) { peer <- ch; <-block })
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
	})
}

func TestStressRequestCancelledLateReply(t *testing.T) {
	noLeak(t, func(a, b *Mux) {
		acceptAll(b, func(ch *channel) {
			for req := range ch.Requests() {
				go func() {
					time.Sleep(time.Duration(rand.IntN(2000)) * time.Microsecond)
					req.Reply(true, nil)
				}()
				if rand.IntN(4) == 0 {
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
				defer ch.Close()
				for range 6 {
					cx, cancel := context.WithTimeout(context.Background(), time.Duration(rand.IntN(2000))*time.Microsecond)
					ch.Request(cx, "x", nil)
					cancel()
				}
			}()
		}
		wg.Wait()
		time.Sleep(10 * time.Millisecond)
	})
}

// TestStressStreamReset: the peer's stream is reset (closed at the
// transport) mid-transfer, as a crashed or cancelling peer does.
func TestStressStreamReset(t *testing.T) {
	noLeak(t, func(a, b *Mux) {
		acceptAll(b, func(ch *channel) {
			buf := make([]byte, 1024)
			for i := rand.IntN(10); i > 0; i-- {
				if _, err := ch.Read(buf); err != nil {
					return
				}
			}
			ch.s.Close() // the transport stream, not the channel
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
				buf := make([]byte, 4096)
				for i := 0; i < 200; i++ {
					if _, err := ch.Write(buf); err != nil {
						return
					}
				}
			}()
		}
		wg.Wait()
	})
}

// TestStressCloseDuringRekey closes channels while every record rekeys.
func TestStressCloseDuringRekey(t *testing.T) {
	noLeak(t, func(a, b *Mux) {
		a.setRekeyInterval(time.Nanosecond)
		b.setRekeyInterval(time.Nanosecond)
		acceptAll(b, func(ch *channel) { io.Copy(ch, ch) })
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
				go io.Copy(io.Discard, ch)
				for i := rand.IntN(20); i > 0; i-- {
					if _, err := ch.Write([]byte("rekey me")); err != nil {
						break
					}
				}
				ch.Close()
			}()
		}
		wg.Wait()
	})
}
