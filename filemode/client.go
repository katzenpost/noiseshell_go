package filemode

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
)

// Client drives one file channel. Methods may be called concurrently;
// requests are pipelined and replies matched by id.
type Client struct {
	rw    io.ReadWriteCloser
	hello Hello

	wmu sync.Mutex // one frame at a time on rw

	pmu     sync.Mutex
	pending map[uint32]*pending
	failed  error // set once the reader stops; every call fails with it

	nextID     atomic.Uint32
	nextHandle atomic.Uint32
	done       chan struct{}
}

// pending is one outstanding request. Streaming ops (tree) receive several
// replies; the last one closes the channel.
type pending struct {
	c       *Client
	id      uint32
	stream  bool // several replies, the last with end_of_list (tree)
	replies chan *Reply
	// abandoned is set when the caller stopped waiting (its context
	// ended); the reader then drops the replies that still arrive instead
	// of treating them as unknown.
	abandoned atomic.Bool
}

// ErrClosed: the channel ended.
var ErrClosed = errors.New("filemode: channel closed")

// NewClient starts the reader on rw and waits for the server's hello.
func NewClient(ctx context.Context, rw io.ReadWriteCloser) (*Client, error) {
	c := &Client{rw: rw, pending: map[uint32]*pending{}, done: make(chan struct{})}
	hello := &pending{c: c, id: helloID, replies: make(chan *Reply, 1)}
	c.pending[helloID] = hello
	go c.readLoop()
	if err := hello.wait(ctx, &c.hello); err != nil {
		rw.Close()
		return nil, fmt.Errorf("filemode: waiting for hello: %w", err)
	}
	if c.hello.Version != Version {
		rw.Close()
		return nil, fmt.Errorf("%w: server speaks file protocol version %d, this client %d", ErrProtocol, c.hello.Version, Version)
	}
	if c.hello.MaxRead == 0 || c.hello.MaxWrite == 0 {
		rw.Close()
		return nil, fmt.Errorf("%w: server limits max_read %d, max_write %d", ErrProtocol, c.hello.MaxRead, c.hello.MaxWrite)
	}
	return c, nil
}

// Hello is what the server advertised.
func (c *Client) Hello() Hello { return c.hello }

// Supports reports whether the server advertised op.
func (c *Client) Supports(op string) bool {
	for _, o := range c.hello.Ops {
		if o == op {
			return true
		}
	}
	return false
}

// Close ends the channel; outstanding calls fail with ErrClosed.
func (c *Client) Close() error {
	err := c.rw.Close()
	<-c.done
	return err
}

// readLoop delivers replies to their pendings until rw fails.
func (c *Client) readLoop() {
	defer close(c.done)
	var err error
	for {
		var r Reply
		if err = ReadFrame(c.rw, &r); err != nil {
			break
		}
		c.pmu.Lock()
		p := c.pending[r.ID]
		c.pmu.Unlock()
		if p == nil {
			err = fmt.Errorf("%w: reply to unknown request %d", ErrProtocol, r.ID)
			break
		}
		if p.abandoned.Load() {
			if !p.stream || r.Code != CodeOK || lastPage(r.Result) {
				c.forget(r.ID)
			}
			continue
		}
		p.replies <- &r
	}
	if errors.Is(err, io.EOF) {
		err = ErrClosed
	}
	c.pmu.Lock()
	c.failed = err
	for id, p := range c.pending {
		close(p.replies)
		delete(c.pending, id)
	}
	c.pmu.Unlock()
	c.rw.Close()
}

// NewHandle returns a fresh client-chosen handle id (9P fid style), so an
// openat and the reads that use it can be sent together.
func (c *Client) NewHandle() Handle {
	for {
		h := c.nextHandle.Add(1)
		if h != RootHandle {
			return h
		}
	}
}

// sendStream is send for an op with several replies.
func (c *Client) sendStream(op string, params any) (*pending, error) {
	return c.sendPending(op, params, true)
}

// send writes one request and registers its pending.
func (c *Client) send(op string, params any) (*pending, error) {
	return c.sendPending(op, params, false)
}

func (c *Client) sendPending(op string, params any, stream bool) (*pending, error) {
	p, err := Marshal(params)
	if err != nil {
		return nil, err
	}
	id := c.nextID.Add(1)
	pend := &pending{c: c, id: id, stream: stream, replies: make(chan *Reply, pendingBuffer)}
	c.pmu.Lock()
	if c.failed != nil {
		c.pmu.Unlock()
		return nil, c.failed
	}
	c.pending[id] = pend
	c.pmu.Unlock()
	c.wmu.Lock()
	err = WriteFrame(c.rw, &Request{ID: id, Op: op, Params: p})
	c.wmu.Unlock()
	if err != nil {
		c.forget(id)
		return nil, err
	}
	return pend, nil
}

// pendingBuffer is how many replies a pending holds before the reader
// blocks: tree pages ahead of the consumer.
const pendingBuffer = 4

func (c *Client) forget(id uint32) {
	c.pmu.Lock()
	delete(c.pending, id)
	c.pmu.Unlock()
}

// lastPage reports whether a streamed result is the final page.
func lastPage(res Params) bool {
	var page EntriesResult
	return Unmarshal(res, &page) != nil || page.EndOfList
}

// next returns the next reply, or the failure. On cancellation the pending
// is abandoned: the reply it still owes is dropped when it arrives.
func (p *pending) next(ctx context.Context) (*Reply, error) {
	select {
	case r, ok := <-p.replies:
		if !ok {
			p.c.pmu.Lock()
			err := p.c.failed
			p.c.pmu.Unlock()
			if err == nil {
				err = ErrClosed
			}
			return nil, err
		}
		return r, nil
	case <-ctx.Done():
		p.abandoned.Store(true)
		return nil, ctx.Err()
	}
}

// wait takes the single reply of a non-streaming op and decodes its result
// into v (which may be nil).
func (p *pending) wait(ctx context.Context, v any) error {
	r, err := p.next(ctx)
	if err != nil {
		return err
	}
	p.c.forget(p.id)
	if r.Code != CodeOK {
		return &Error{Code: r.Code, Msg: r.Msg}
	}
	if v == nil {
		return nil
	}
	return Unmarshal(r.Result, v)
}

// call sends and waits.
func (c *Client) call(ctx context.Context, op string, params, result any) error {
	p, err := c.send(op, params)
	if err != nil {
		return err
	}
	return p.wait(ctx, result)
}

// Walk opens a directory handle for names under dir (at most MaxWalk).
func (c *Client) Walk(ctx context.Context, dir Handle, names ...string) (Handle, error) {
	h := c.NewHandle()
	var res HandleResult
	if err := c.call(ctx, OpWalk, &WalkParams{Dir: dir, Names: names, Handle: &h}, &res); err != nil {
		return 0, err
	}
	return res.Handle, nil
}

// WalkPath walks any number of components, MaxWalk at a time, closing the
// intermediate handles.
func (c *Client) WalkPath(ctx context.Context, dir Handle, names []string) (Handle, error) {
	if len(names) == 0 {
		return c.Walk(ctx, dir)
	}
	cur, owned := dir, false
	for len(names) > 0 {
		n := min(len(names), MaxWalk)
		next, err := c.Walk(ctx, cur, names[:n]...)
		if owned {
			c.CloseHandle(ctx, cur)
		}
		if err != nil {
			return 0, err
		}
		cur, owned, names = next, true, names[n:]
	}
	return cur, nil
}

// Open opens name under dir with the access bits; mode (before the umask)
// applies when creating, 0 meaning DefaultCreateMode.
func (c *Client) Open(ctx context.Context, dir Handle, name string, access uint32, mode uint32) (Handle, error) {
	h := c.NewHandle()
	p := &OpenatParams{Dir: dir, Name: name, Access: access, Handle: &h}
	if mode != 0 {
		p.Mode = &mode
	}
	var res HandleResult
	if err := c.call(ctx, OpOpenat, p, &res); err != nil {
		return 0, err
	}
	return res.Handle, nil
}

// Read reads up to n bytes at off; eof reports that the file ended.
func (c *Client) Read(ctx context.Context, h Handle, off uint64, n uint32) (data []byte, eof bool, err error) {
	var res DataResult
	if err := c.call(ctx, OpRead, &ReadParams{Handle: h, Offset: off, Len: n}, &res); err != nil {
		return nil, false, err
	}
	return res.Data, res.EOF, nil
}

// Write writes data at off (ignored for append handles).
func (c *Client) Write(ctx context.Context, h Handle, off uint64, data []byte) error {
	return c.call(ctx, OpWrite, &WriteParams{Handle: h, Offset: off, Data: data}, nil)
}

// CloseHandle closes a handle.
func (c *Client) CloseHandle(ctx context.Context, h Handle) error {
	return c.call(ctx, OpClose, &HandleParams{Handle: h}, nil)
}

// Stat is lstat of name under dir.
func (c *Client) Stat(ctx context.Context, dir Handle, name string, want uint32) (*Attrs, error) {
	var res AttrsResult
	if err := c.call(ctx, OpStat, &StatParams{Dir: dir, Name: name, Want: want}, &res); err != nil {
		return nil, err
	}
	return &res.Attrs, nil
}

// Fstat is stat of a handle.
func (c *Client) Fstat(ctx context.Context, h Handle, want uint32) (*Attrs, error) {
	var res AttrsResult
	if err := c.call(ctx, OpFstat, &HandleParams{Handle: h, Want: want}, &res); err != nil {
		return nil, err
	}
	return &res.Attrs, nil
}

// Fsetstat sets mode, atime and mtime (the non-nil ones) on a handle.
func (c *Client) Fsetstat(ctx context.Context, h Handle, attrs Attrs) error {
	return c.call(ctx, OpFsetstat, &FsetstatParams{Handle: h, Attrs: attrs}, nil)
}

// ReaddirPage reads the next page of a directory handle.
func (c *Client) ReaddirPage(ctx context.Context, h Handle, want uint32, budget uint32) (*EntriesResult, error) {
	var res EntriesResult
	if err := c.call(ctx, OpReaddir, &ReaddirParams{Handle: h, Want: want, Budget: budget}, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// Readdir reads a whole directory handle.
func (c *Client) Readdir(ctx context.Context, h Handle, want uint32) ([]Entry, error) {
	var out []Entry
	for {
		page, err := c.ReaddirPage(ctx, h, want, 0)
		if err != nil {
			return nil, err
		}
		for _, e := range page.Entries {
			if err := validName(e.Name); err != nil {
				return nil, fmt.Errorf("%w: server sent entry %q", ErrProtocol, e.Name)
			}
		}
		out = append(out, page.Entries...)
		if page.EndOfList {
			return out, nil
		}
	}
}

// Mkdir creates name under dir; mode 0 means DefaultMkdirMode.
func (c *Client) Mkdir(ctx context.Context, dir Handle, name string, mode uint32) error {
	p := &MkdiratParams{Dir: dir, Name: name}
	if mode != 0 {
		p.Mode = &mode
	}
	return c.call(ctx, OpMkdirat, p, nil)
}

// Unlink removes a file, or a directory with UnlinkRemoveDir.
func (c *Client) Unlink(ctx context.Context, dir Handle, name string, flags uint32) error {
	return c.call(ctx, OpUnlinkat, &UnlinkatParams{Dir: dir, Name: name, Flags: flags}, nil)
}

// Rename renames with POSIX replace semantics.
func (c *Client) Rename(ctx context.Context, oldDir Handle, oldName string, newDir Handle, newName string) error {
	return c.call(ctx, OpRenameat, &TwoNamesParams{OldDir: oldDir, OldName: oldName, NewDir: newDir, NewName: newName}, nil)
}

// Link creates a hard link newName to oldName.
func (c *Client) Link(ctx context.Context, oldDir Handle, oldName string, newDir Handle, newName string) error {
	return c.call(ctx, OpLinkat, &TwoNamesParams{OldDir: oldDir, OldName: oldName, NewDir: newDir, NewName: newName}, nil)
}

// Symlink creates name under dir pointing at target.
func (c *Client) Symlink(ctx context.Context, dir Handle, name, target string) error {
	return c.call(ctx, OpSymlinkat, &SymlinkatParams{Dir: dir, Name: name, Target: target}, nil)
}

// Readlink reads a symlink's target.
func (c *Client) Readlink(ctx context.Context, dir Handle, name string) (string, error) {
	var res TargetResult
	if err := c.call(ctx, OpReadlinkat, &NameParams{Dir: dir, Name: name}, &res); err != nil {
		return "", err
	}
	return res.Target, nil
}

// Fsync flushes a handle to stable storage.
func (c *Client) Fsync(ctx context.Context, h Handle) error {
	return c.call(ctx, OpFsync, &HandleParams{Handle: h}, nil)
}

// Statvfs describes the filesystem of a handle.
func (c *Client) Statvfs(ctx context.Context, h Handle) (*StatvfsResult, error) {
	var res StatvfsResult
	if err := c.call(ctx, OpStatvfs, &HandleParams{Handle: h}, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// CopyData copies n bytes (0: to the end of src) between two handles on the
// server and returns how many were copied.
func (c *Client) CopyData(ctx context.Context, src Handle, srcOff uint64, n uint64, dst Handle, dstOff uint64) (uint64, error) {
	var res CountResult
	if err := c.call(ctx, OpCopyData, &CopyDataParams{Src: src, SrcOff: srcOff, Len: n, Dst: dst, DstOff: dstOff}, &res); err != nil {
		return 0, err
	}
	return res.N, nil
}

// Tree streams the subtree under dir to fn, parents before children.
// Depth 0 means MaxTreeDepth. fn returning an error stops the walk client
// side (the server's remaining pages are drained).
func (c *Client) Tree(ctx context.Context, dir Handle, depth uint32, want uint32, fn func(Entry) error) error {
	p, err := c.sendStream(OpTree, &TreeParams{Dir: dir, Depth: depth, Want: want})
	if err != nil {
		return err
	}
	var fnErr error
	for {
		r, err := p.next(ctx)
		if err != nil {
			return err
		}
		if r.Code != CodeOK {
			c.forget(p.id)
			return &Error{Code: r.Code, Msg: r.Msg}
		}
		var page EntriesResult
		if err := Unmarshal(r.Result, &page); err != nil {
			return err
		}
		for _, e := range page.Entries {
			if fnErr != nil {
				break
			}
			for _, n := range e.Components {
				if err := validName(n); err != nil {
					return fmt.Errorf("%w: server sent component %q", ErrProtocol, n)
				}
			}
			if len(e.Components) == 0 {
				return fmt.Errorf("%w: tree entry without components", ErrProtocol)
			}
			fnErr = fn(e)
		}
		if page.EndOfList {
			c.forget(p.id)
			return fnErr
		}
	}
}

// ErrPath is a remote path the client refuses to send: absolute, or with a
// ".." component. Remote paths are relative to the server's file root.
var ErrPath = errors.New("filemode: remote path must be relative to the file root and contain no \"..\"")

// SplitPath turns a slash-separated remote path into components, dropping
// empty and "." ones. It is the only place the client interprets a path
// string; the server never does.
func SplitPath(p string) ([]string, error) {
	if strings.HasPrefix(p, "/") {
		return nil, fmt.Errorf("%w: %q", ErrPath, p)
	}
	var out []string
	for _, c := range strings.Split(p, "/") {
		switch c {
		case "", ".":
			continue
		case "..":
			return nil, fmt.Errorf("%w: %q", ErrPath, p)
		}
		out = append(out, c)
	}
	return out, nil
}
