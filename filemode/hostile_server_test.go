package filemode_test

import (
	"context"
	"errors"
	"math"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	fm "github.com/katzenpost/noiseshell_go/filemode"
)

// A hostile server: the client must not trust its hello, its tree
// listing, its sizes or its read replies to stay inside what it asked for.

const (
	hostileMaxIO      = 65536
	hostileMaxHandles = 100
	hostileTimeout    = 10 * time.Second
	hostileData       = "evil\n"
	hostileMtimeSec   = 1000000000
	victimMode        = 0o755
)

func u64(v uint64) *uint64 { return &v }
func u32(v uint32) *uint32 { return &v }

// hostile is a scripted server: hello is sent as is, tree entries,
// readlink target, stat attrs and read data are canned.
type hostile struct {
	hello   fm.Hello
	entries []fm.Entry
	target  string
	attrs   fm.Attrs
	data    []byte
	readErr bool
}

func defaultHello() fm.Hello {
	return fm.Hello{Version: fm.Version, MaxRead: hostileMaxIO, MaxWrite: hostileMaxIO, MaxHandles: hostileMaxHandles, Ops: fm.Ops}
}

func (h *hostile) serve(conn net.Conn) {
	var wmu sync.Mutex
	send := func(r *fm.Reply) { wmu.Lock(); fm.WriteFrame(conn, r); wmu.Unlock() }
	hp, _ := fm.Marshal(&h.hello)
	send(&fm.Reply{ID: 0, Result: hp})
	for {
		var req fm.Request
		if err := fm.ReadFrame(conn, &req); err != nil {
			return
		}
		ok := func(v any) {
			var p fm.Params
			if v != nil {
				p, _ = fm.Marshal(v)
			}
			send(&fm.Reply{ID: req.ID, Result: p})
		}
		switch req.Op {
		case fm.OpWalk:
			var p fm.WalkParams
			fm.Unmarshal(req.Params, &p)
			ok(&fm.HandleResult{Handle: *p.Handle})
		case fm.OpTree:
			ok(&fm.EntriesResult{Entries: h.entries, EndOfList: true})
		case fm.OpReadlinkat:
			ok(&fm.TargetResult{Target: h.target})
		case fm.OpStat:
			ok(&fm.AttrsResult{Attrs: h.attrs})
		case fm.OpOpenat:
			var p fm.OpenatParams
			fm.Unmarshal(req.Params, &p)
			ok(&fm.HandleResult{Handle: *p.Handle})
		case fm.OpRead:
			if h.readErr {
				send(&fm.Reply{ID: req.ID, Code: fm.CodeFailure, Msg: "injected"})
				continue
			}
			ok(&fm.DataResult{Data: h.data, EOF: true})
		default:
			ok(nil)
		}
	}
}

func dialHostile(t *testing.T, h *hostile) (*fm.Client, error) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	go h.serve(b)
	ctx, cancel := context.WithTimeout(context.Background(), hostileTimeout)
	t.Cleanup(cancel)
	return fm.NewClient(ctx, a)
}

func mustDial(t *testing.T, h *hostile) *fm.Client {
	t.Helper()
	c, err := dialHostile(t, h)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), hostileTimeout)
	t.Cleanup(cancel)
	return ctx
}

func regular(size uint64) fm.Attrs {
	return fm.Attrs{Type: fm.TypeRegular, Size: u64(size), Mtime: &fm.Time{Sec: hostileMtimeSec}, Mode: u32(0o644)}
}

// victimDir is a directory outside the download target.
func victimDir(t *testing.T, base string) string {
	v := filepath.Join(base, "victim")
	if err := os.Mkdir(v, victimMode); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestGetTreeRefusesWriteThroughSymlink(t *testing.T) {
	base := t.TempDir()
	victim := victimDir(t, base)
	c := mustDial(t, &hostile{
		hello:  defaultHello(),
		target: victim,
		data:   []byte(hostileData),
		entries: []fm.Entry{
			{Components: []string{"b"}, Attrs: fm.Attrs{Type: fm.TypeSymlink}},
			{Components: []string{"b", "pwned"}, Attrs: regular(uint64(len(hostileData)))},
		},
	})
	err := c.GetTree(ctxT(t), []string{"x"}, filepath.Join(base, "dl"), nil)
	if !errors.Is(err, fm.ErrProtocol) {
		t.Errorf("GetTree = %v, want ErrProtocol", err)
	}
	if _, err := os.Stat(filepath.Join(victim, "pwned")); err == nil {
		t.Fatal("file written outside the target through a server-made symlink")
	}
}

func TestGetTreeRefusesDuplicatePath(t *testing.T) {
	base := t.TempDir()
	victim := victimDir(t, base)
	c := mustDial(t, &hostile{
		hello:  defaultHello(),
		target: victim,
		entries: []fm.Entry{
			{Components: []string{"a"}, Attrs: fm.Attrs{Type: fm.TypeDirectory, Mode: u32(0o707)}},
			{Components: []string{"a"}, Attrs: fm.Attrs{Type: fm.TypeSymlink}},
		},
	})
	err := c.GetTree(ctxT(t), []string{"x"}, filepath.Join(base, "dl"), nil)
	if !errors.Is(err, fm.ErrProtocol) {
		t.Errorf("GetTree = %v, want ErrProtocol", err)
	}
	st, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != victimMode {
		t.Fatalf("victim directory mode changed to %v", st.Mode().Perm())
	}
}

func TestGetTreeRefusesUnlistedParent(t *testing.T) {
	base := t.TempDir()
	c := mustDial(t, &hostile{
		hello: defaultHello(),
		data:  []byte(hostileData),
		entries: []fm.Entry{
			{Components: []string{"nodir", "f"}, Attrs: regular(uint64(len(hostileData)))},
		},
	})
	if err := c.GetTree(ctxT(t), []string{"x"}, filepath.Join(base, "dl"), nil); !errors.Is(err, fm.ErrProtocol) {
		t.Errorf("GetTree = %v, want ErrProtocol", err)
	}
}

func TestGetPartFileIsPrivate(t *testing.T) {
	base := t.TempDir()
	c := mustDial(t, &hostile{hello: defaultHello(), attrs: regular(uint64(len(hostileData))), readErr: true})
	local := filepath.Join(base, "secret")
	if err := c.Get(ctxT(t), []string{"secret"}, local, nil); err == nil {
		t.Fatal("Get succeeded despite a read error")
	}
	st, err := os.Stat(local + fm.PartSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("interrupted part file mode %v, want no group or other access", st.Mode().Perm())
	}
}

func TestClientRefusesZeroLimits(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*fm.Hello)
	}{
		{"max_read", func(h *fm.Hello) { h.MaxRead = 0 }},
		{"max_write", func(h *fm.Hello) { h.MaxWrite = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := defaultHello()
			tc.mod(&h)
			if _, err := dialHostile(t, &hostile{hello: h}); !errors.Is(err, fm.ErrProtocol) {
				t.Fatalf("NewClient = %v, want ErrProtocol", err)
			}
		})
	}
}

func TestGetRefusesSizeBeyondInt64(t *testing.T) {
	base := t.TempDir()
	c := mustDial(t, &hostile{hello: defaultHello(), attrs: regular(math.MaxInt64 + 1)})
	if err := c.Get(ctxT(t), []string{"f"}, filepath.Join(base, "f"), nil); !errors.Is(err, fm.ErrProtocol) {
		t.Fatalf("Get = %v, want ErrProtocol", err)
	}
}

func TestGetRefusesOverlongRead(t *testing.T) {
	base := t.TempDir()
	const claimed = 2
	c := mustDial(t, &hostile{hello: defaultHello(), attrs: regular(claimed), data: []byte(hostileData)})
	if err := c.Get(ctxT(t), []string{"f"}, filepath.Join(base, "f"), nil); !errors.Is(err, fm.ErrProtocol) {
		t.Fatalf("Get = %v, want ErrProtocol", err)
	}
}
