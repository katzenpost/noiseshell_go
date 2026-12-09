package filemode

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

// pair runs a server on a temp root and returns a client to it; the server
// must end cleanly.
func pair(t *testing.T, opts Options) (*Client, string) {
	t.Helper()
	c, root, done := pairErr(t, opts)
	t.Cleanup(func() {
		c.Close()
		if err := <-done; err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("server: %v", err)
		}
	})
	return c, root
}

// pairErr is pair with the server's exit error left to the caller.
func pairErr(t *testing.T, opts Options) (*Client, string, <-chan error) {
	t.Helper()
	root := t.TempDir()
	rf, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	opts.Root = rf
	a, b := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, b, opts); rf.Close() }()
	c, err := NewClient(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); cancel() })
	return c, root, done
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return c
}

func code(err error) uint32 {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return 0xffff
}

func u64(v uint64) *uint64 { return &v }
func u32(v uint32) *uint32 { return &v }
func str(v string) *string { return &v }

// vector is one encoded frame of testdata/vectors.json.
type vector struct {
	Name string `json:"name"`
	Hex  string `json:"hex"`
}

func TestVectors(t *testing.T) {
	frames := []struct {
		name string
		v    any
	}{
		{"hello", &Reply{ID: 0, Result: must(Marshal(&Hello{Version: 1, MaxRead: DefaultMaxRead, MaxWrite: DefaultMaxWrite, MaxHandles: DefaultMaxHandles, Ops: Ops, Attrs: AttrKeys}))}},
		{"walk", &Request{ID: 1, Op: OpWalk, Params: must(Marshal(&WalkParams{Dir: RootHandle, Names: []string{"src", "main.go"}, Handle: u32(7)}))}},
		{"openat", &Request{ID: 2, Op: OpOpenat, Params: must(Marshal(&OpenatParams{Dir: 7, Name: "out.bin", Access: AccessWrite | AccessCreate | AccessTruncate, Mode: u32(0o644), Handle: u32(8)}))}},
		{"read", &Request{ID: 3, Op: OpRead, Params: must(Marshal(&ReadParams{Handle: 8, Offset: 65536, Len: 65536}))}},
		{"write", &Request{ID: 4, Op: OpWrite, Params: must(Marshal(&WriteParams{Handle: 8, Offset: 0, Data: []byte("hi")}))}},
		{"stat_reply", &Reply{ID: 5, Result: must(Marshal(&AttrsResult{Attrs: Attrs{Type: TypeRegular, Size: u64(2), Mode: u32(0o644), Mtime: &Time{Sec: 1700000000, Nsec: 5}, Owner: str("d"), Group: str("wheel"), Nlink: u32(1)}}))}},
		{"readdir_reply", &Reply{ID: 6, Result: must(Marshal(&EntriesResult{Entries: []Entry{{Name: "a", Attrs: Attrs{Type: TypeDirectory}}}, EndOfList: true}))}},
		{"tree_page", &Reply{ID: 7, Result: must(Marshal(&EntriesResult{Entries: []Entry{{Components: []string{"a", "b"}, Attrs: Attrs{Type: TypeSymlink}}}}))}},
		{"renameat", &Request{ID: 8, Op: OpRenameat, Params: must(Marshal(&TwoNamesParams{OldDir: 0, OldName: "x.part", NewDir: 0, NewName: "x"}))}},
		{"symlinkat", &Request{ID: 9, Op: OpSymlinkat, Params: must(Marshal(&SymlinkatParams{Dir: 0, Name: "l", Target: "../t"}))}},
		{"copy_data", &Request{ID: 10, Op: OpCopyData, Params: must(Marshal(&CopyDataParams{Src: 1, SrcOff: 0, Len: 0, Dst: 2, DstOff: 10}))}},
		{"error", &Reply{ID: 11, Code: CodeNoSuchFile, Msg: "no such file or directory"}},
		{"empty_ok", &Reply{ID: 12}},
	}
	var got []vector
	for _, f := range frames {
		var buf bytes.Buffer
		if err := WriteFrame(&buf, f.v); err != nil {
			t.Fatal(err)
		}
		got = append(got, vector{f.name, hex.EncodeToString(buf.Bytes())})
	}
	path := filepath.Join("testdata", "vectors.json")
	if *update {
		b, _ := json.MarshalIndent(got, "", "  ")
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want []vector
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("vectors differ from %s (run with -update to regenerate):\n%+v", path, got)
	}
	// Every vector decodes back to the same frame.
	for i, f := range frames {
		raw, _ := hex.DecodeString(got[i].Hex)
		var back any
		if _, ok := f.v.(*Request); ok {
			back = &Request{}
		} else {
			back = &Reply{}
		}
		if err := ReadFrame(bytes.NewReader(raw), back); err != nil {
			t.Fatalf("%s: %v", f.name, err)
		}
		if !reflect.DeepEqual(back, f.v) {
			t.Fatalf("%s: round trip %+v != %+v", f.name, back, f.v)
		}
	}
	// The spec quotes the first bytes of the empty reply.
	if got[len(got)-1].Hex != "00000005a2000c0100" {
		t.Fatalf("empty_ok vector %s", got[len(got)-1].Hex)
	}
}

func TestCodecLimits(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, &Request{ID: 1, Op: OpWrite, Params: must(Marshal(&WriteParams{Data: make([]byte, MaxFrame)}))}); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized frame: %v", err)
	}
	// Unknown map key, duplicate key and indefinite length are refused.
	for _, bad := range []string{"a3000001600299", "a2000001006000", "bf0000016000ff"} {
		raw, _ := hex.DecodeString(bad)
		var r Request
		if err := Unmarshal(raw, &r); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if err := ReadFrame(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff}), &Request{}); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("length prefix: %v", err)
	}
}

func TestHelloAndHandles(t *testing.T) {
	c, root := pair(t, Options{})
	h := c.Hello()
	if h.Version != Version || h.MaxRead != DefaultMaxRead || h.MaxWrite != DefaultMaxWrite || h.MaxHandles != DefaultMaxHandles || !reflect.DeepEqual(h.Ops, Ops) || !reflect.DeepEqual(h.Attrs, AttrKeys) || h.ReadOnly {
		t.Fatalf("hello %+v", h)
	}
	cx := ctx(t)
	os.MkdirAll(filepath.Join(root, "a", "b"), 0o755)
	os.WriteFile(filepath.Join(root, "a", "b", "f"), []byte("hello"), 0o644)
	// Walk two components, open and read, with client-chosen handles sent
	// in one batch: the open's reply is not awaited before the read.
	d, err := c.Walk(cx, RootHandle, "a", "b")
	if err != nil {
		t.Fatal(err)
	}
	fh := c.NewHandle()
	p1, err := c.send(OpOpenat, &OpenatParams{Dir: d, Name: "f", Access: AccessRead, Handle: &fh})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := c.send(OpRead, &ReadParams{Handle: fh, Offset: 1, Len: 3})
	if err != nil {
		t.Fatal(err)
	}
	var hr HandleResult
	if err := p1.wait(cx, &hr); err != nil || hr.Handle != fh {
		t.Fatalf("open: %v %+v", err, hr)
	}
	var dr DataResult
	if err := p2.wait(cx, &dr); err != nil || string(dr.Data) != "ell" || dr.EOF {
		t.Fatalf("read: %v %+v", err, dr)
	}
	// Short read at the end reports eof; a read past the end is empty+eof.
	data, eof, err := c.Read(cx, fh, 3, 10)
	if err != nil || string(data) != "lo" || !eof {
		t.Fatalf("tail read: %q %v %v", data, eof, err)
	}
	data, eof, err = c.Read(cx, fh, 50, 10)
	if err != nil || len(data) != 0 || !eof {
		t.Fatalf("past end: %q %v %v", data, eof, err)
	}
	// Handle rules: in use, zero, unknown, root close, dir/file confusion.
	if err := c.call(cx, OpOpenat, &OpenatParams{Dir: d, Name: "f", Access: AccessRead, Handle: &fh}, &hr); code(err) != CodeInvalidParameter {
		t.Fatalf("handle in use: %v", err)
	}
	zero := RootHandle
	if err := c.call(cx, OpOpenat, &OpenatParams{Dir: d, Name: "f", Access: AccessRead, Handle: &zero}, &hr); code(err) != CodeInvalidParameter {
		t.Fatalf("handle 0: %v", err)
	}
	if _, _, err := c.Read(cx, 999, 0, 1); code(err) != CodeInvalidHandle {
		t.Fatalf("unknown handle: %v", err)
	}
	if err := c.CloseHandle(cx, RootHandle); code(err) != CodeInvalidParameter {
		t.Fatalf("close root: %v", err)
	}
	if _, _, err := c.Read(cx, d, 0, 1); code(err) != CodeFileIsADirectory {
		t.Fatalf("read dir: %v", err)
	}
	if _, err := c.Walk(cx, fh, "x"); code(err) != CodeNotADirectory {
		t.Fatalf("walk file: %v", err)
	}
	if _, _, err := c.Read(cx, fh, 0, DefaultMaxRead+1); code(err) != CodeInvalidParameter {
		t.Fatalf("read over max: %v", err)
	}
	// Server-chosen handle when the client sends none.
	var hr2 HandleResult
	if err := c.call(cx, OpWalk, &WalkParams{Dir: RootHandle, Names: []string{"a"}}, &hr2); err != nil || hr2.Handle == RootHandle {
		t.Fatalf("server-chosen: %v %+v", err, hr2)
	}
	if err := c.CloseHandle(cx, fh); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Read(cx, fh, 0, 1); code(err) != CodeInvalidHandle {
		t.Fatalf("closed handle: %v", err)
	}
	// Too many handles.
	small, _ := pair(t, Options{MaxHandles: 3})
	if _, err := small.Walk(cx, RootHandle); err != nil {
		t.Fatal(err)
	}
	if _, err := small.Walk(cx, RootHandle); err != nil {
		t.Fatal(err)
	}
	if _, err := small.Walk(cx, RootHandle); code(err) != CodeTooManyHandles {
		t.Fatalf("limit: %v", err)
	}
	// Walk of more than MaxWalk names.
	many := make([]string, MaxWalk+1)
	for i := range many {
		many[i] = "a"
	}
	if _, err := c.Walk(cx, RootHandle, many...); code(err) != CodeInvalidParameter {
		t.Fatalf("long walk: %v", err)
	}
	// Unknown operation.
	if err := c.call(cx, "bogus", &HandleParams{}, nil); code(err) != CodeOpUnsupported {
		t.Fatalf("unknown op: %v", err)
	}
	// Bad params.
	if err := c.call(cx, OpRead, &SymlinkatParams{Dir: 0, Name: "x", Target: "y"}, nil); code(err) != CodeBadMessage {
		t.Fatalf("bad params: %v", err)
	}
}

func TestEscapesRefused(t *testing.T) {
	c, root := pair(t, Options{})
	cx := ctx(t)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o644)
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "abs-link"))
	os.Symlink("../"+filepath.Base(outside)+"/secret", filepath.Join(root, "rel-link"))
	os.Symlink(outside, filepath.Join(root, "dir-link"))
	os.Symlink("..", filepath.Join(root, "up-link"))
	os.WriteFile(filepath.Join(root, "plain"), []byte("p"), 0o644)
	os.Symlink("plain", filepath.Join(root, "inside-link"))

	// Names the protocol forbids outright.
	for _, name := range []string{"..", ".", "", "a/b", "/etc", "x\x00y", strings.Repeat("n", MaxNameLen+1)} {
		if _, err := c.Stat(cx, RootHandle, name, WantType); code(err) != CodeInvalidFilename {
			t.Errorf("stat %q: %v", name, err)
		}
		if _, err := c.Open(cx, RootHandle, name, AccessRead, 0); code(err) != CodeInvalidFilename {
			t.Errorf("open %q: %v", name, err)
		}
		if _, err := c.Walk(cx, RootHandle, name); code(err) != CodeInvalidFilename {
			t.Errorf("walk %q: %v", name, err)
		}
		if err := c.Mkdir(cx, RootHandle, name, 0); code(err) != CodeInvalidFilename {
			t.Errorf("mkdir %q: %v", name, err)
		}
		if err := c.Rename(cx, RootHandle, "plain", RootHandle, name); code(err) != CodeInvalidFilename {
			t.Errorf("rename to %q: %v", name, err)
		}
	}
	// Symlinks leading out of the root: refused on open and walk, whether
	// the platform follows constrained (permission denied) or never
	// follows (link loop).
	escape := func(err error) bool { return code(err) == CodePermissionDenied || code(err) == CodeLinkLoop }
	for _, name := range []string{"abs-link", "rel-link"} {
		if _, err := c.Open(cx, RootHandle, name, AccessRead, 0); !escape(err) {
			t.Errorf("open %s: %v", name, err)
		}
	}
	for _, name := range []string{"dir-link", "up-link"} {
		if _, err := c.Walk(cx, RootHandle, name); !escape(err) {
			t.Errorf("walk %s: %v", name, err)
		}
		if _, err := c.Open(cx, RootHandle, name, AccessRead|AccessDirectory, 0); !escape(err) {
			t.Errorf("open dir %s: %v", name, err)
		}
	}
	// A symlink to a file inside the root is followed where the platform
	// can constrain the lookup, and refused where it cannot.
	_, err := c.Open(cx, RootHandle, "inside-link", AccessRead, 0)
	switch runtime.GOOS {
	case "linux", "freebsd":
		if err != nil {
			t.Errorf("inside link: %v", err)
		}
	default:
		if code(err) != CodeLinkLoop {
			t.Errorf("inside link: %v", err)
		}
	}
	// NoFollow refuses it everywhere; stat reports the link itself.
	if _, err := c.Open(cx, RootHandle, "inside-link", AccessRead|AccessNoFollow, 0); code(err) != CodeLinkLoop {
		t.Errorf("nofollow: %v", err)
	}
	if a, err := c.Stat(cx, RootHandle, "abs-link", WantType); err != nil || a.Type != TypeSymlink {
		t.Errorf("lstat: %v %+v", err, a)
	}
	// readlink reports the target verbatim; it is only content.
	if tg, err := c.Readlink(cx, RootHandle, "up-link"); err != nil || tg != ".." {
		t.Errorf("readlink: %q %v", tg, err)
	}
	// Non-regular files cannot be opened.
	if runtime.GOOS != "windows" {
		if err := syscallMkfifo(filepath.Join(root, "fifo")); err == nil {
			if _, err := c.Open(cx, RootHandle, "fifo", AccessRead, 0); code(err) != CodeOpUnsupported {
				t.Errorf("fifo: %v", err)
			}
		}
	}
}

func TestDirectoryOps(t *testing.T) {
	c, root := pair(t, Options{})
	cx := ctx(t)
	if err := c.Mkdir(cx, RootHandle, "d", 0o750); err != nil {
		t.Fatal(err)
	}
	if err := c.Mkdir(cx, RootHandle, "d", 0); code(err) != CodeFileAlreadyExists {
		t.Fatalf("mkdir exists: %v", err)
	}
	d, err := c.Walk(cx, RootHandle, "d")
	if err != nil {
		t.Fatal(err)
	}
	// Many entries, paged by a small budget.
	const n = 300
	for i := 0; i < n; i++ {
		os.WriteFile(filepath.Join(root, "d", fmt.Sprintf("f%03d", i)), []byte{byte(i)}, 0o600)
	}
	var pages int
	names := map[string]bool{}
	for {
		page, err := c.ReaddirPage(cx, d, WantAll, 2048)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, e := range page.Entries {
			if names[e.Name] {
				t.Fatalf("duplicate %s", e.Name)
			}
			names[e.Name] = true
			if e.Attrs.Type != TypeRegular || e.Attrs.Size == nil || *e.Attrs.Size != 1 || e.Attrs.Mode == nil || *e.Attrs.Mode != 0o600 || e.Attrs.Owner == nil || e.Attrs.Mtime == nil || e.Attrs.Nlink == nil {
				t.Fatalf("entry %+v", e)
			}
		}
		if page.EndOfList {
			break
		}
	}
	if len(names) != n || pages < 5 {
		t.Fatalf("%d names in %d pages", len(names), pages)
	}
	// A further page is empty and final; Readdir on a fresh handle lists all.
	if page, err := c.ReaddirPage(cx, d, WantType, 0); err != nil || len(page.Entries) != 0 || !page.EndOfList {
		t.Fatalf("after end: %+v %v", page, err)
	}
	d2, _ := c.Walk(cx, RootHandle, "d")
	if all, err := c.Readdir(cx, d2, WantType); err != nil || len(all) != n {
		t.Fatalf("readdir: %d %v", len(all), err)
	}
	// stat/fstat agree; fstat of a directory handle works.
	a, err := c.Stat(cx, RootHandle, "d", WantAll)
	if err != nil || a.Type != TypeDirectory || *a.Mode != 0o750 {
		t.Fatalf("stat d: %v %+v", err, a)
	}
	if fa, err := c.Fstat(cx, d, WantAll); err != nil || fa.Type != TypeDirectory || *fa.Mode != 0o750 {
		t.Fatalf("fstat d: %v %+v", err, fa)
	}
	// rmdir needs the flag and an empty directory.
	if err := c.Unlink(cx, RootHandle, "d", 0); code(err) == CodeOK {
		t.Fatal("unlink of a directory succeeded")
	}
	if err := c.Unlink(cx, RootHandle, "d", UnlinkRemoveDir); code(err) != CodeDirNotEmpty {
		t.Fatalf("rmdir non-empty: %v", err)
	}
	if err := c.Unlink(cx, RootHandle, "d", 99); code(err) != CodeInvalidParameter {
		t.Fatalf("bad flags: %v", err)
	}
	c.Mkdir(cx, RootHandle, "empty", 0)
	if err := c.Unlink(cx, RootHandle, "empty", UnlinkRemoveDir); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Stat(cx, RootHandle, "empty", WantType); code(err) != CodeNoSuchFile {
		t.Fatalf("after rmdir: %v", err)
	}
	if _, err := c.Walk(cx, RootHandle, "d", "missing"); code(err) != CodeNoSuchPath {
		t.Fatalf("walk missing: %v", err)
	}
	// statvfs of the root.
	if runtime.GOOS == "linux" || runtime.GOOS == "freebsd" || runtime.GOOS == "darwin" {
		if sv, err := c.Statvfs(cx, RootHandle); err != nil || sv.Blocks == 0 || sv.Frsize == 0 {
			t.Fatalf("statvfs: %v %+v", err, sv)
		}
	}
	// tree: parents before children, components relative to the request.
	os.MkdirAll(filepath.Join(root, "t", "x", "y"), 0o755)
	os.WriteFile(filepath.Join(root, "t", "x", "y", "leaf"), []byte("l"), 0o644)
	os.Symlink("leaf", filepath.Join(root, "t", "x", "y", "link"))
	th, _ := c.Walk(cx, RootHandle, "t")
	var seen []string
	if err := c.Tree(cx, th, 0, WantType|WantSize, func(e Entry) error {
		seen = append(seen, strings.Join(e.Components, "/")+":"+fmt.Sprint(e.Attrs.Type))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{"x:2", "x/y:2", "x/y/leaf:1", "x/y/link:3"}
	if len(seen) != 4 || seen[0] != want[0] || seen[1] != want[1] {
		t.Fatalf("tree %v", seen)
	}
	// depth 1 lists only the top level; a tiny budget pages.
	var top int
	c.Tree(cx, th, 1, WantType, func(Entry) error { top++; return nil })
	if top != 1 {
		t.Fatalf("depth 1: %d", top)
	}
	pg, _ := c.send(OpTree, &TreeParams{Dir: th, Depth: 0, Want: WantType, Budget: 1})
	var replies int
	for {
		r, err := pg.next(cx)
		if err != nil {
			t.Fatal(err)
		}
		replies++
		var page EntriesResult
		Unmarshal(r.Result, &page)
		if page.EndOfList {
			break
		}
	}
	if replies < 4 {
		t.Fatalf("budget 1 gave %d pages", replies)
	}
}

func TestFileOps(t *testing.T) {
	c, root := pair(t, Options{})
	cx := ctx(t)
	// Create with mode, write at offsets, append, truncate, excl.
	h, err := c.Open(cx, RootHandle, "f", AccessRead|AccessWrite|AccessCreate|AccessExcl, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(cx, RootHandle, "f", AccessWrite|AccessCreate|AccessExcl, 0); code(err) != CodeFileAlreadyExists {
		t.Fatalf("excl: %v", err)
	}
	if err := c.Write(cx, h, 4, []byte("5678")); err != nil {
		t.Fatal(err)
	}
	if err := c.Write(cx, h, 0, []byte("1234")); err != nil {
		t.Fatal(err)
	}
	if err := c.Write(cx, h, 0, make([]byte, DefaultMaxWrite+1)); code(err) != CodeInvalidParameter {
		t.Fatalf("write over max: %v", err)
	}
	if err := c.Fsync(cx, h); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(root, "f"))
	if uint32(st.Mode().Perm()) != 0o640&^umask(t) || st.Size() != 8 {
		t.Fatalf("created %v %d", st.Mode(), st.Size())
	}
	ah, err := c.Open(cx, RootHandle, "f", AccessAppend, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Write(cx, ah, 0, []byte("9")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "f")); string(b) != "123456789" {
		t.Fatalf("content %q", b)
	}
	if _, err := c.Open(cx, RootHandle, "f", AccessRead|1<<20, 0); code(err) != CodeInvalidParameter {
		t.Fatalf("unknown access bit: %v", err)
	}
	// fsetstat: mode and mtime; other attributes refused.
	mt := &Time{Sec: 1600000000, Nsec: 123456789}
	if err := c.Fsetstat(cx, h, Attrs{Mode: u32(0o600), Mtime: mt}); err != nil {
		t.Fatal(err)
	}
	a, _ := c.Fstat(cx, h, WantAll)
	if *a.Mode != 0o600 || a.Mtime.Sec != mt.Sec || (a.Mtime.Nsec != mt.Nsec && runtime.GOOS != "darwin") {
		t.Fatalf("fsetstat: %+v", a)
	}
	if err := c.Fsetstat(cx, h, Attrs{Size: u64(1)}); code(err) != CodeInvalidParameter {
		t.Fatalf("fsetstat size: %v", err)
	}
	// copy_data: whole file, range, overlap refused, fallback or kernel.
	dh, _ := c.Open(cx, RootHandle, "copy", AccessRead|AccessWrite|AccessCreate|AccessTruncate, 0)
	n, err := c.CopyData(cx, h, 0, 0, dh, 0)
	if err != nil || n != 9 {
		t.Fatalf("copy: %d %v", n, err)
	}
	n, err = c.CopyData(cx, h, 2, 3, dh, 9)
	if err != nil || n != 3 {
		t.Fatalf("copy range: %d %v", n, err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "copy")); string(b) != "123456789345" {
		t.Fatalf("copy content %q", b)
	}
	if _, err := c.CopyData(cx, dh, 0, 5, dh, 2); code(err) != CodeInvalidParameter {
		t.Fatalf("overlap: %v", err)
	}
	if n, err := c.CopyData(cx, dh, 0, 2, dh, 6); err != nil || n != 2 {
		t.Fatalf("same file disjoint: %d %v", n, err)
	}
	if _, err := c.CopyData(cx, h, 0, 1, ah, 0); code(err) != CodeInvalidParameter {
		t.Fatalf("append dst: %v", err)
	}
	// rename replaces atomically; link counts; symlink and readlink.
	os.WriteFile(filepath.Join(root, "g"), []byte("old"), 0o644)
	if err := c.Rename(cx, RootHandle, "f", RootHandle, "g"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "g")); string(b) != "123456789" {
		t.Fatalf("rename replace %q", b)
	}
	if _, err := os.Lstat(filepath.Join(root, "f")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old name survived rename")
	}
	if err := c.Rename(cx, RootHandle, "nope", RootHandle, "x"); code(err) != CodeNoSuchFile {
		t.Fatalf("rename missing: %v", err)
	}
	c.Mkdir(cx, RootHandle, "sub", 0)
	sub, _ := c.Walk(cx, RootHandle, "sub")
	if err := c.Link(cx, RootHandle, "g", sub, "hard"); err != nil {
		t.Fatal(err)
	}
	if a, _ := c.Stat(cx, RootHandle, "g", WantNlink); *a.Nlink != 2 {
		t.Fatalf("nlink %d", *a.Nlink)
	}
	if err := c.Symlink(cx, sub, "soft", "../g"); err != nil {
		t.Fatal(err)
	}
	if tg, err := c.Readlink(cx, sub, "soft"); err != nil || tg != "../g" {
		t.Fatalf("readlink %q %v", tg, err)
	}
	if err := c.Symlink(cx, sub, "bad", ""); code(err) != CodeInvalidParameter {
		t.Fatalf("empty target: %v", err)
	}
	if _, err := c.Readlink(cx, RootHandle, "g"); code(err) != CodeInvalidParameter && code(err) != CodeFailure {
		t.Fatalf("readlink regular: %v", err)
	}
	if err := c.Unlink(cx, sub, "hard", 0); err != nil {
		t.Fatal(err)
	}
	// rename a directory over a non-empty directory fails, over an empty
	// one succeeds (POSIX).
	c.Mkdir(cx, RootHandle, "e1", 0)
	c.Mkdir(cx, RootHandle, "e2", 0)
	if err := c.Rename(cx, RootHandle, "e1", RootHandle, "e2"); err != nil {
		t.Fatalf("rename over empty dir: %v", err)
	}
	if err := c.Rename(cx, RootHandle, "e2", RootHandle, "sub"); code(err) != CodeDirNotEmpty && code(err) != CodeFileAlreadyExists {
		t.Fatalf("rename over non-empty: %v", err)
	}
}

func TestReadOnlyAndPolicy(t *testing.T) {
	cx := ctx(t)
	ro, root := pair(t, Options{ReadOnly: true})
	os.WriteFile(filepath.Join(root, "f"), []byte("x"), 0o644)
	h := ro.Hello()
	if !h.ReadOnly {
		t.Fatal("hello does not say read-only")
	}
	for _, op := range h.Ops {
		if Writes(op) {
			t.Fatalf("read-only hello advertises %s", op)
		}
	}
	if _, err := ro.Open(cx, RootHandle, "f", AccessRead, 0); err != nil {
		t.Fatalf("read open: %v", err)
	}
	if _, err := ro.Open(cx, RootHandle, "f", AccessWrite, 0); code(err) != CodeWriteProtect {
		t.Fatalf("write open: %v", err)
	}
	if _, err := ro.Open(cx, RootHandle, "n", AccessRead|AccessCreate, 0); code(err) != CodeWriteProtect {
		t.Fatalf("create open: %v", err)
	}
	if err := ro.Mkdir(cx, RootHandle, "d", 0); code(err) != CodeWriteProtect {
		t.Fatalf("mkdir: %v", err)
	}
	if err := ro.Unlink(cx, RootHandle, "f", 0); code(err) != CodeWriteProtect {
		t.Fatalf("unlink: %v", err)
	}
	if err := ro.Rename(cx, RootHandle, "f", RootHandle, "g"); code(err) != CodeWriteProtect {
		t.Fatalf("rename: %v", err)
	}
	if a, err := ro.Stat(cx, RootHandle, "f", WantSize); err != nil || *a.Size != 1 {
		t.Fatalf("stat: %v", err)
	}
	// Deny list beats allow list; allow list excludes the rest.
	pol, root2 := pair(t, Options{Allow: []string{OpWalk, OpStat, OpReaddir, OpOpenat, OpRead, OpClose, OpTree}, Deny: []string{OpTree}})
	os.WriteFile(filepath.Join(root2, "f"), []byte("x"), 0o644)
	ops := pol.Hello().Ops
	if !reflect.DeepEqual(ops, []string{OpWalk, OpOpenat, OpRead, OpClose, OpStat, OpReaddir}) {
		t.Fatalf("policy ops %v", ops)
	}
	if _, err := pol.Stat(cx, RootHandle, "f", WantSize); err != nil {
		t.Fatal(err)
	}
	if err := pol.Tree(cx, RootHandle, 0, WantType, func(Entry) error { return nil }); code(err) != CodeOpDenied {
		t.Fatalf("denied: %v", err)
	}
	if err := pol.Mkdir(cx, RootHandle, "d", 0); code(err) != CodeOpDenied {
		t.Fatalf("not allowed: %v", err)
	}
	if _, err := pol.Open(cx, RootHandle, "g", AccessWrite|AccessCreate, 0); err != nil {
		t.Fatalf("openat allowed with write bits (not read-only): %v", err)
	}
}

func TestTransfers(t *testing.T) {
	c, root := pair(t, Options{})
	cx := ctx(t)
	local := t.TempDir()
	big := make([]byte, 3<<20+777)
	rand.Read(big)
	// Put a file, then get it back; progress is reported and ends at total.
	src := filepath.Join(local, "big.bin")
	os.WriteFile(src, big, 0o640)
	os.Chtimes(src, time.Unix(1500000000, 0), time.Unix(1500000000, 250))
	var last int64
	prog := func(path string, done, total int64) { last = done }
	if err := c.Put(cx, src, []string{"up", "big.bin"}, prog); code(err) != CodeNoSuchPath {
		t.Fatalf("put into missing dir: %v", err)
	}
	c.Mkdir(cx, RootHandle, "up", 0)
	if err := c.Put(cx, src, []string{"up", "big.bin"}, prog); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, "up", "big.bin"))
	if err != nil || !bytes.Equal(got, big) || last != int64(len(big)) {
		t.Fatalf("put: %v %d bytes, progress %d", err, len(got), last)
	}
	st, _ := os.Stat(filepath.Join(root, "up", "big.bin"))
	wantMtime := time.Unix(1500000000, 250)
	if runtime.GOOS != "linux" && runtime.GOOS != "freebsd" {
		wantMtime = wantMtime.Truncate(time.Microsecond) // futimes
	}
	if st.Mode().Perm() != 0o640 || !st.ModTime().Equal(wantMtime) {
		t.Fatalf("put attrs %v %v", st.Mode(), st.ModTime())
	}
	if _, err := os.Lstat(filepath.Join(root, "up", "big.bin"+PartSuffix)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("part file left behind")
	}
	// Put into an existing directory keeps the local name.
	if err := c.Put(cx, src, []string{"up"}, nil); err != nil {
		t.Fatal(err)
	}
	// Up to date: a second put does not rewrite (mtime of the remote stays).
	os.Chtimes(filepath.Join(root, "up", "big.bin"), time.Unix(1500000000, 250), time.Unix(1500000000, 250))
	before, _ := os.Stat(filepath.Join(root, "up", "big.bin"))
	time.Sleep(20 * time.Millisecond)
	if err := c.Put(cx, src, []string{"up", "big.bin"}, nil); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(filepath.Join(root, "up", "big.bin"))
	if !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("up-to-date file was rewritten")
	}
	// Get into a directory, and to a name.
	down := filepath.Join(local, "down")
	os.Mkdir(down, 0o755)
	if err := c.Get(cx, []string{"up", "big.bin"}, down, prog); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(down, "big.bin")); !bytes.Equal(got, big) {
		t.Fatal("get differs")
	}
	gst, _ := os.Stat(filepath.Join(down, "big.bin"))
	if !gst.ModTime().Equal(time.Unix(1500000000, 250)) || gst.Mode().Perm() != 0o640 {
		t.Fatalf("get attrs %v %v", gst.Mode(), gst.ModTime())
	}
	if err := c.Get(cx, []string{"up", "big.bin"}, filepath.Join(down, "renamed"), nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(cx, []string{"up"}, down, nil); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("get dir: %v", err)
	}
	if err := c.Get(cx, []string{"up", "nope"}, down, nil); code(err) != CodeNoSuchFile {
		t.Fatalf("get missing: %v", err)
	}
	// Resume: a part file with the remote's mtime is continued from its
	// size, so junk in its first half survives (that is what resume means).
	part := filepath.Join(down, "resumed"+PartSuffix)
	junk := bytes.Repeat([]byte{0xee}, 1<<20)
	os.WriteFile(part, junk, 0o600)
	os.Chtimes(part, time.Unix(1500000000, 250), time.Unix(1500000000, 250))
	if err := c.Get(cx, []string{"up", "big.bin"}, filepath.Join(down, "resumed"), nil); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(filepath.Join(down, "resumed"))
	if len(got) != len(big) || !bytes.Equal(got[:1<<20], junk) || !bytes.Equal(got[1<<20:], big[1<<20:]) {
		t.Fatal("resume did not continue from the part")
	}
	// A part with another mtime starts over.
	os.Remove(filepath.Join(down, "resumed"))
	os.WriteFile(part, junk, 0o600)
	if err := c.Get(cx, []string{"up", "big.bin"}, filepath.Join(down, "resumed"), nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(down, "resumed")); !bytes.Equal(got, big) {
		t.Fatal("stale part was resumed")
	}
	// Remote resume for put: a remote part with the local mtime continues.
	rpart := filepath.Join(root, "up", "res"+PartSuffix)
	os.WriteFile(rpart, junk, 0o600)
	os.Chtimes(rpart, time.Unix(1500000000, 250), time.Unix(1500000000, 250))
	if err := c.Put(cx, src, []string{"up", "res"}, nil); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(filepath.Join(root, "up", "res"))
	if len(got) != len(big) || !bytes.Equal(got[:1<<20], junk) || !bytes.Equal(got[1<<20:], big[1<<20:]) {
		t.Fatal("put resume did not continue from the part")
	}
	// Interrupted get leaves a part stamped with the remote mtime.
	ictx, cancel := context.WithCancel(cx)
	if err := c.Get(ictx, []string{"up", "big.bin"}, filepath.Join(down, "cut"), func(string, int64, int64) { cancel() }); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted get: %v", err)
	}
	if pst, err := os.Stat(filepath.Join(down, "cut"+PartSuffix)); err != nil || !pst.ModTime().Equal(time.Unix(1500000000, 250)) {
		t.Fatalf("interrupted part: %v %v", pst, err)
	}
	// Empty file.
	os.WriteFile(filepath.Join(local, "empty"), nil, 0o644)
	if err := c.Put(cx, filepath.Join(local, "empty"), []string{"empty"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(cx, []string{"empty"}, filepath.Join(down, "empty"), nil); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(down, "empty")); err != nil || st.Size() != 0 {
		t.Fatalf("empty: %v", err)
	}
}

func TestTreeTransfers(t *testing.T) {
	c, root := pair(t, Options{})
	cx := ctx(t)
	local := t.TempDir()
	src := filepath.Join(local, "tree")
	const files = 1000
	for i := 0; i < files; i++ {
		d := filepath.Join(src, fmt.Sprintf("d%02d", i%20), fmt.Sprintf("e%d", i%3))
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, fmt.Sprintf("f%04d", i)), []byte(fmt.Sprintf("file %d\n", i)), 0o600)
	}
	os.Symlink("d00/e0/f0000", filepath.Join(src, "link"))
	os.Chmod(filepath.Join(src, "d01"), 0o700)
	var count int
	prog := func(path string, done, total int64) {
		if done == total && total > 0 {
			count++
		}
	}
	if err := c.PutTree(cx, src, []string{"remote", "tree"}, prog); code(err) != CodeNoSuchPath {
		t.Fatalf("put tree into missing parent: %v", err)
	}
	c.Mkdir(cx, RootHandle, "remote", 0)
	if err := c.PutTree(cx, src, []string{"remote", "tree"}, prog); err != nil {
		t.Fatal(err)
	}
	if count != files {
		t.Fatalf("%d files reported complete", count)
	}
	if b, err := os.ReadFile(filepath.Join(root, "remote", "tree", "d07", "e1", "f0007")); err != nil || string(b) != "file 7\n" {
		t.Fatalf("put tree content: %q %v", b, err)
	}
	if tg, err := os.Readlink(filepath.Join(root, "remote", "tree", "link")); err != nil || tg != "d00/e0/f0000" {
		t.Fatalf("put tree symlink: %q %v", tg, err)
	}
	if st, _ := os.Stat(filepath.Join(root, "remote", "tree", "d01")); st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", st.Mode())
	}
	// Idempotent: a second put skips everything that is up to date.
	if err := c.PutTree(cx, src, []string{"remote", "tree"}, nil); err != nil {
		t.Fatal(err)
	}
	// Get it back and compare.
	dst := filepath.Join(local, "back")
	if err := c.GetTree(cx, []string{"remote", "tree"}, dst, nil); err != nil {
		t.Fatal(err)
	}
	var n int
	filepath.WalkDir(dst, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			n++
			rel, _ := filepath.Rel(dst, p)
			a, _ := os.ReadFile(p)
			b, _ := os.ReadFile(filepath.Join(src, rel))
			if !bytes.Equal(a, b) {
				t.Errorf("%s differs", rel)
			}
		}
		return nil
	})
	if n != files {
		t.Fatalf("%d files came back", n)
	}
	if tg, err := os.Readlink(filepath.Join(dst, "link")); err != nil || tg != "d00/e0/f0000" {
		t.Fatalf("get tree symlink: %q %v", tg, err)
	}
	if st, _ := os.Stat(filepath.Join(dst, "d01")); st.Mode().Perm() != 0o700 {
		t.Fatalf("got dir mode %v", st.Mode())
	}
	if err := c.GetTree(cx, []string{"remote", "nope"}, dst, nil); code(err) != CodeNoSuchPath {
		t.Fatalf("get missing tree: %v", err)
	}
	// RemoveTree takes the whole tree down, deepest first; a file too.
	if err := c.RemoveTree(cx, []string{"remote", "tree"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "remote", "tree")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("tree survived RemoveTree")
	}
	os.WriteFile(filepath.Join(root, "remote", "f"), []byte("x"), 0o644)
	if err := c.RemoveTree(cx, []string{"remote", "f"}); err != nil {
		t.Fatal(err)
	}
	if err := c.RemoveTree(cx, []string{"remote", "f"}); code(err) != CodeNoSuchFile {
		t.Fatalf("remove missing: %v", err)
	}
}

func TestSplitPath(t *testing.T) {
	if p, err := SplitPath("a//b/./c/"); err != nil || !reflect.DeepEqual(p, []string{"a", "b", "c"}) {
		t.Fatalf("%v %v", p, err)
	}
	if p, err := SplitPath(""); err != nil || len(p) != 0 {
		t.Fatalf("empty: %v %v", p, err)
	}
	for _, bad := range []string{"/abs", "a/../b", ".."} {
		if _, err := SplitPath(bad); !errors.Is(err, ErrPath) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestChannelEnds(t *testing.T) {
	c, _, done := pairErr(t, Options{})
	cx := ctx(t)
	// A protocol violation from the client ends the channel: every
	// outstanding and later call fails.
	c.wmu.Lock()
	c.rw.Write([]byte{0, 0, 0, 3, 0xff, 0xff, 0xff})
	c.wmu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := c.Stat(cx, RootHandle, "x", WantType); err != nil && code(err) == 0xffff {
			expectProtocolExit(t, done)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("channel survived a malformed frame")
}

func expectProtocolExit(t *testing.T, done <-chan error) {
	t.Helper()
	if err := <-done; !errors.Is(err, ErrProtocol) {
		t.Fatalf("server exit: %v", err)
	}
}
