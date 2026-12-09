package ipc

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"testing"
	"time"
)

const (
	tHello  Type = 1
	tHelloR Type = 2
	tOnce   Type = 3
	tOnceR  Type = 4
	tLater  Type = 5
	tLaterR Type = 6
	tNever  Type = 7
	tFD     Type = 8
	tFDR    Type = 9
)

type hello struct {
	Name string `cbor:"0,keyasint"`
}

type reply struct {
	Echo string `cbor:"0,keyasint"`
	Seen int    `cbor:"1,keyasint"`
}

// pair returns both ends as Conns.
func pair(t *testing.T) (*Conn, *Conn) {
	t.Helper()
	a, childEnd, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(childEnd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func serve(t *testing.T, c *Conn, table Table) (<-chan error, *bytes.Buffer) {
	t.Helper()
	var logbuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logbuf, nil))
	done := make(chan error, 1)
	go func() { done <- Serve(c, table, log) }()
	return done, &logbuf
}

func wait(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop")
		return nil
	}
}

func newTable(seen *int) Table {
	table := Table{}
	table[tHello] = &Entry{Flags: Permit, Handler: func(c *Conn, body []byte, fd *os.File) error {
		var h hello
		if err := Decode(body, &h); err != nil {
			return err
		}
		*seen++
		return c.Send(tHelloR, reply{Echo: h.Name, Seen: *seen})
	}}
	table[tOnce] = &Entry{Flags: Permit | Once, Handler: func(c *Conn, body []byte, fd *os.File) error {
		table.Permit(tLater)
		return c.Send(tOnceR, nil)
	}}
	table[tLater] = &Entry{Handler: func(c *Conn, body []byte, fd *os.File) error {
		return c.Send(tLaterR, nil)
	}}
	table[tFD] = &Entry{Flags: Permit, Handler: func(c *Conn, body []byte, fd *os.File) error {
		if fd == nil {
			return errors.New("no fd")
		}
		defer fd.Close()
		b := make([]byte, 5)
		n, _ := fd.Read(b)
		return c.Send(tFDR, reply{Echo: string(b[:n])})
	}}
	return table
}

func TestRequestReplyAndOnce(t *testing.T) {
	client, server := pair(t)
	var seen int
	done, _ := serve(t, server, newTable(&seen))
	var r reply
	for i := 1; i <= 3; i++ {
		if _, err := client.Request(tHello, hello{Name: "a"}, tHelloR, &r); err != nil || r.Echo != "a" || r.Seen != i {
			t.Fatalf("%+v %v", r, err)
		}
	}
	// tLater is not permitted until tOnce ran.
	if _, err := client.Request(tOnce, nil, tOnceR, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Request(tLater, nil, tLaterR, nil); err != nil {
		t.Fatal(err)
	}
	// A second tOnce is fatal: the server closes and the client sees it.
	if _, err := client.Request(tOnce, nil, tOnceR, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("second once: %v", err)
	}
	if err := wait(t, done); !errors.Is(err, ErrViolation) {
		t.Fatalf("server: %v", err)
	}
}

func TestLaterBeforeOnceIsFatal(t *testing.T) {
	client, server := pair(t)
	var seen int
	done, logbuf := serve(t, server, newTable(&seen))
	if _, err := client.Request(tLater, nil, tLaterR, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("premature: %v", err)
	}
	if err := wait(t, done); !errors.Is(err, ErrViolation) {
		t.Fatalf("server: %v", err)
	}
	if !bytes.Contains(logbuf.Bytes(), []byte("unpermitted request")) {
		t.Fatalf("log %q", logbuf.String())
	}
}

func TestUnknownTypeIsFatal(t *testing.T) {
	client, server := pair(t)
	var seen int
	done, _ := serve(t, server, newTable(&seen))
	if _, err := client.Request(tNever, nil, tHelloR, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("unknown: %v", err)
	}
	if err := wait(t, done); !errors.Is(err, ErrViolation) {
		t.Fatalf("server: %v", err)
	}
}

func TestMalformedBodyIsFatal(t *testing.T) {
	client, server := pair(t)
	var seen int
	done, _ := serve(t, server, newTable(&seen))
	// A map with an unknown key.
	if _, err := client.Request(tHello, map[int]string{0: "a", 9: "x"}, tHelloR, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("unknown key: %v", err)
	}
	if err := wait(t, done); !errors.Is(err, ErrViolation) || seen != 0 {
		t.Fatalf("server: %v seen %d", err, seen)
	}
}

func TestOversizeIsFatal(t *testing.T) {
	client, server := pair(t)
	var seen int
	done, logbuf := serve(t, server, newTable(&seen))
	if err := client.Send(tHello, hello{Name: string(make([]byte, MaxMessage))}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("send oversize: %v", err)
	}
	// A forged header claiming more than MaxMessage.
	hdr := []byte{0xff, 0xff, 0xff, 0xff, byte(tHello)}
	if _, err := client.c.Write(hdr); err != nil {
		t.Fatal(err)
	}
	if err := wait(t, done); !errors.Is(err, ErrViolation) {
		t.Fatalf("server: %v", err)
	}
	if !bytes.Contains(logbuf.Bytes(), []byte("MaxMessage")) {
		t.Fatalf("log %q", logbuf.String())
	}
}

func TestWrongReplyType(t *testing.T) {
	a, b := pair(t)
	go func() {
		typ, _, _, err := b.Recv()
		if err != nil || typ != tHello {
			return
		}
		b.Send(tOnceR, nil)
	}()
	if _, err := a.Request(tHello, hello{Name: "x"}, tHelloR, nil); !errors.Is(err, ErrUnexpectedType) {
		t.Fatalf("wrong reply: %v", err)
	}
}

func TestDescriptorPassing(t *testing.T) {
	client, server := pair(t)
	var seen int
	done, _ := serve(t, server, newTable(&seen))
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.WriteString("hello")
	w.Close()
	c := client
	c.mu.Lock()
	if err := c.SendFD(tFD, nil, r); err != nil {
		t.Fatal(err)
	}
	r.Close()
	var rep reply
	if _, err := c.Expect(tFDR, &rep); err != nil || rep.Echo != "hello" {
		t.Fatalf("%+v %v", rep, err)
	}
	c.mu.Unlock()
	// A reply can carry a descriptor too.
	table := Table{tFD: &Entry{Flags: Permit, Handler: func(c *Conn, body []byte, fd *os.File) error {
		pr, pw, err := os.Pipe()
		if err != nil {
			return err
		}
		defer pr.Close()
		defer pw.Close()
		pw.WriteString("back")
		return c.SendFD(tFDR, nil, pr)
	}}}
	client2, server2 := pair(t)
	done2, _ := serve(t, server2, table)
	fd, err := client2.Request(tFD, nil, tFDR, nil)
	if err != nil || fd == nil {
		t.Fatalf("%v %v", fd, err)
	}
	b := make([]byte, 4)
	if _, err := fd.Read(b); err != nil || string(b) != "back" {
		t.Fatalf("%q %v", b, err)
	}
	fd.Close()
	client.Close()
	client2.Close()
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	if err := wait(t, done2); err != nil {
		t.Fatal(err)
	}
}

func TestNewRejectsNonSocket(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "f")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(f); err == nil {
		t.Fatal("regular file accepted")
	}
}

// TestPublicKeySizedMessage sends a body as large as a Classic McEliece
// public key (mceliece8192128-X25519), which Config, KeyInfoReply and
// Authorize carry.
func TestPublicKeySizedMessage(t *testing.T) {
	a, b := pair(t)
	type keyMsg struct {
		Key []byte `cbor:"0,keyasint"`
	}
	key := bytes.Repeat([]byte{7}, 1357856)
	errc := make(chan error, 1)
	go func() { errc <- a.Send(tHello, keyMsg{Key: key}) }()
	var got keyMsg
	if _, err := b.Expect(tHello, &got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Key, key) {
		t.Fatal("key mangled")
	}
}
