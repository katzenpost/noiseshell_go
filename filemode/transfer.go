package filemode

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Progress reports a transfer's state: the file (remote path for Get,
// local for Put), bytes done and the total, at most every
// ProgressInterval and once when the file completes. Skipped files report
// done == total at once. Calls are made one at a time, though a tree
// transfer moves several files at once, so a Progress needs no lock.
type Progress func(path string, done, total int64)

// Transfer errors.
var (
	// ErrNotRegular: the source is not a regular file (a directory needs
	// the tree transfer; a symlink or device is not copied).
	ErrNotRegular = errors.New("filemode: not a regular file")
	// ErrPathDepth: a tree is deeper than MaxTreeDepth.
	ErrPathDepth = errors.New("filemode: tree too deep")
)

// pipeline runs functions with at most Outstanding in flight and stops at
// the first error.
type pipeline struct {
	sem    chan struct{}
	wg     sync.WaitGroup
	mu     sync.Mutex
	err    error
	parent context.Context
	ctx    context.Context
	cancel context.CancelFunc
}

func newPipeline(ctx context.Context, width int) *pipeline {
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	return &pipeline{sem: make(chan struct{}, width), parent: parent, ctx: ctx, cancel: cancel}
}

// run starts fn once a slot is free; after a failure it does nothing.
func (p *pipeline) run(fn func(ctx context.Context) error) {
	if p.acquire() {
		p.go_(fn)
	}
}

// acquire takes a slot, or reports false once the pipeline has stopped.
func (p *pipeline) acquire() bool {
	select {
	case p.sem <- struct{}{}:
		return true
	case <-p.ctx.Done():
		return false
	}
}

// release gives a slot back without running anything.
func (p *pipeline) release() { <-p.sem }

// go_ runs fn in a slot acquire took; the caller used the gap to send its
// request in order.
func (p *pipeline) go_(fn func(ctx context.Context) error) {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		defer p.release()
		if err := fn(p.ctx); err != nil {
			p.fail(err)
		}
	}()
}

func (p *pipeline) fail(err error) {
	p.mu.Lock()
	if p.err == nil {
		p.err = err
	}
	p.mu.Unlock()
	p.cancel()
}

// wait returns the first error once everything started has finished, or
// the caller's cancellation.
func (p *pipeline) wait() error {
	p.wg.Wait()
	p.cancel()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err == nil {
		p.err = p.parent.Err()
	}
	return p.err
}

// failed reports whether the pipeline already stopped.
func (p *pipeline) failed() bool { return p.ctx.Err() != nil }

// reporter rate-limits Progress for one file.
type reporter struct {
	fn    Progress
	path  string
	total int64
	mu    sync.Mutex
	done  int64
	last  time.Time
}

func (r *reporter) add(n int64) {
	if r.fn == nil {
		return
	}
	r.mu.Lock()
	r.done += n
	now := time.Now()
	emit := r.last.IsZero() || now.Sub(r.last) >= ProgressInterval
	if emit {
		r.last = now
	}
	done := r.done
	r.mu.Unlock()
	if emit {
		r.fn(r.path, done, r.total)
	}
}

func (r *reporter) finish() {
	if r.fn != nil {
		r.fn(r.path, r.total, r.total)
	}
}

// sameTime compares a local mtime to a remote one at the precision both
// sides can store.
func sameTime(local time.Time, remote *Time) bool {
	return remote != nil && local.Unix() == remote.Sec && uint32(local.Nanosecond()) == remote.Nsec
}

func toTime(t time.Time) *Time { return &Time{Sec: t.Unix(), Nsec: uint32(t.Nanosecond())} }

func fromTime(t *Time) time.Time { return time.Unix(t.Sec, int64(t.Nsec)) }

// chunk is the per-request size: ChunkSize capped by the server's limit.
func chunk(limit uint32) uint32 { return min(ChunkSize, limit) }

// Get copies the remote regular file named by the components to local,
// writing local+PartSuffix and renaming it into place. A local that is a
// directory receives the file under its remote name. An existing local
// with the remote's size and mtime is left alone; a part file with the
// remote's mtime is resumed from its size.
func (c *Client) Get(ctx context.Context, remote []string, local string, progress Progress) error {
	progress = serial(progress)
	if len(remote) == 0 {
		return fmt.Errorf("%w: the root", ErrNotRegular)
	}
	dir, err := c.WalkPath(ctx, RootHandle, remote[:len(remote)-1])
	if err != nil {
		return err
	}
	defer c.CloseHandle(ctx, dir)
	name := remote[len(remote)-1]
	a, err := c.Stat(ctx, dir, name, WantTransfer)
	if err != nil {
		return err
	}
	if st, err := os.Stat(local); err == nil && st.IsDir() {
		local = filepath.Join(local, name)
	}
	root, err := os.OpenRoot(filepath.Dir(local))
	if err != nil {
		return err
	}
	defer root.Close()
	return c.getFile(ctx, dir, name, filepath.ToSlash(filepath.Join(remote...)), a, root, filepath.Base(local), progress)
}

// getFile transfers one regular file whose attributes are known. The open,
// the reads and the close are sent as one burst against a client-chosen
// handle, so a small file costs one round trip.
// Every local operation goes through root, so a symlink (one a hostile
// server had the client create, say) cannot lead a write or a chmod out
// of the directory being written.
func (c *Client) getFile(ctx context.Context, dir Handle, name, remotePath string, a *Attrs, root *os.Root, local string, progress Progress) error {
	if a.Type != TypeRegular {
		return fmt.Errorf("%w: %s", ErrNotRegular, remotePath)
	}
	if a.Size == nil || a.Mtime == nil {
		return fmt.Errorf("%w: server omitted size or mtime", ErrProtocol)
	}
	if *a.Size > math.MaxInt64 {
		return fmt.Errorf("%w: size %d of %s", ErrProtocol, *a.Size, remotePath)
	}
	size := int64(*a.Size)
	rep := &reporter{fn: progress, path: remotePath, total: size}
	if st, err := root.Stat(local); err == nil && st.Mode().IsRegular() && st.Size() == size && sameTime(st.ModTime(), a.Mtime) {
		rep.finish()
		return nil
	}
	part := local + PartSuffix
	var offset int64
	if st, err := root.Lstat(part); err == nil && st.Mode().IsRegular() && st.Size() <= size && sameTime(st.ModTime(), a.Mtime) {
		offset = st.Size()
	}
	flags := os.O_WRONLY | os.O_CREATE
	if offset == 0 {
		flags |= os.O_TRUNC
	}
	f, err := root.OpenFile(part, flags, fs.FileMode(PartFileMode))
	if err != nil {
		return err
	}
	f.Chmod(fs.FileMode(PartFileMode)) // a resumed part from before may be wider
	// Whatever happens, the part is cut to the contiguous prefix that
	// arrived and keeps the remote mtime, so a later run may resume it.
	mtime := fromTime(a.Mtime)
	complete := false
	prefix := offset
	defer func() {
		if !complete {
			f.Truncate(prefix)
			f.Close()
			root.Chtimes(part, mtime, mtime)
		}
	}()
	h := c.NewHandle()
	open, err := c.send(OpOpenat, &OpenatParams{Dir: dir, Name: name, Access: AccessRead, Handle: &h})
	if err != nil {
		return err
	}
	rep.add(offset)
	readErr := c.readInto(ctx, h, f, offset, size, rep, &prefix)
	closeP, _ := c.send(OpClose, &HandleParams{Handle: h})
	if err := open.wait(context.WithoutCancel(ctx), nil); err != nil {
		return err
	}
	if readErr != nil {
		return readErr
	}
	if closeP != nil {
		closeP.wait(context.WithoutCancel(ctx), nil)
	}
	if a.Mode != nil {
		f.Chmod(fs.FileMode(*a.Mode & 0o777))
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := root.Chtimes(part, mtime, mtime); err != nil {
		return err
	}
	if err := root.Rename(part, local); err != nil {
		return err
	}
	complete = true
	rep.finish()
	return nil
}

// readInto pipelines reads of [offset, size) into f at the same offsets,
// Outstanding at a time, and keeps *prefix at the end of the contiguous
// run of chunks that have landed, for the resume stamp.
func (c *Client) readInto(ctx context.Context, h Handle, f *os.File, offset, size int64, rep *reporter, prefix *int64) error {
	step := int64(chunk(c.hello.MaxRead))
	p := newPipeline(ctx, Outstanding)
	var mu sync.Mutex
	end := size // where the file actually ended, if short
	landed := map[int64]bool{}
	advance := func() {
		for landed[*prefix] {
			delete(landed, *prefix)
			*prefix += step
		}
		if *prefix > end {
			*prefix = end
		}
	}
	for off := offset; off < size && !p.failed(); off += step {
		off := off
		n := min(step, size-off)
		pend, err := c.send(OpRead, &ReadParams{Handle: h, Offset: uint64(off), Len: uint32(n)})
		if err != nil {
			p.fail(err)
			break
		}
		p.run(func(ctx context.Context) error {
			var res DataResult
			if err := pend.wait(ctx, &res); err != nil {
				return err
			}
			if int64(len(res.Data)) > n {
				return fmt.Errorf("%w: read of %d bytes returned %d", ErrProtocol, n, len(res.Data))
			}
			if _, err := f.WriteAt(res.Data, off); err != nil {
				return err
			}
			rep.add(int64(len(res.Data)))
			mu.Lock()
			if res.EOF || int64(len(res.Data)) < n {
				end = min(end, off+int64(len(res.Data)))
			}
			landed[off] = true
			advance()
			mu.Unlock()
			return nil
		})
	}
	if err := p.wait(); err != nil {
		return err
	}
	if end < size {
		return f.Truncate(end)
	}
	return nil
}

// Put copies the local regular file to the remote components, writing
// name+PartSuffix and renaming it into place. A remote that is an existing
// directory receives the file under its local name. An existing remote
// with the local's size and mtime is left alone; a part with the local's
// mtime is resumed from its size.
func (c *Client) Put(ctx context.Context, local string, remote []string, progress Progress) error {
	progress = serial(progress)
	st, err := os.Stat(local)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%w: %s", ErrNotRegular, local)
	}
	dir, err := c.WalkPath(ctx, RootHandle, remote)
	name := filepath.Base(local)
	if err != nil {
		if len(remote) == 0 {
			return err
		}
		// Not an existing directory: the last component is the file name.
		if dir, err = c.WalkPath(ctx, RootHandle, remote[:len(remote)-1]); err != nil {
			return err
		}
		name = remote[len(remote)-1]
	}
	defer c.CloseHandle(ctx, dir)
	return c.putFile(ctx, local, st, dir, name, progress)
}

// putFile transfers one local regular file into dir under name: the two
// stats go out together, then the open, the writes (in offset order), the
// attribute stamp, the rename and the close as one burst on a
// client-chosen handle.
func (c *Client) putFile(ctx context.Context, local string, st fs.FileInfo, dir Handle, name string, progress Progress) error {
	size := st.Size()
	mtime := st.ModTime()
	rep := &reporter{fn: progress, path: local, total: size}
	part := name + PartSuffix
	statName, err := c.send(OpStat, &StatParams{Dir: dir, Name: name, Want: WantTransfer})
	if err != nil {
		return err
	}
	statPart, err := c.send(OpStat, &StatParams{Dir: dir, Name: part, Want: WantTransfer})
	if err != nil {
		return err
	}
	var cur, prev AttrsResult
	if err := statName.wait(ctx, &cur); err == nil && cur.Attrs.Type == TypeRegular && cur.Attrs.Size != nil && int64(*cur.Attrs.Size) == size && sameTime(mtime, cur.Attrs.Mtime) {
		statPart.wait(ctx, nil)
		rep.finish()
		return nil
	}
	var offset int64
	if err := statPart.wait(ctx, &prev); err == nil && prev.Attrs.Type == TypeRegular && prev.Attrs.Size != nil && int64(*prev.Attrs.Size) <= size && sameTime(mtime, prev.Attrs.Mtime) {
		offset = int64(*prev.Attrs.Size)
	}
	f, err := os.Open(local)
	if err != nil {
		return err
	}
	defer f.Close()
	access := AccessWrite | AccessCreate
	if offset == 0 {
		access |= AccessTruncate
	}
	h := c.NewHandle()
	mode := uint32(st.Mode().Perm())
	open, err := c.send(OpOpenat, &OpenatParams{Dir: dir, Name: part, Access: access, Mode: &mode, Handle: &h})
	if err != nil {
		return err
	}
	rep.add(offset)
	writeErr := c.writeFrom(ctx, f, h, offset, size, rep)
	bg := context.WithoutCancel(ctx)
	if writeErr != nil {
		// The writes went out in offset order, so what the server applied
		// is a prefix; when we were interrupted (not refused) stamp it for
		// a later resume, then release the handle.
		if errors.Is(writeErr, context.Canceled) || errors.Is(writeErr, context.DeadlineExceeded) {
			if p, err := c.send(OpFsetstat, &FsetstatParams{Handle: h, Attrs: Attrs{Mtime: toTime(mtime)}}); err == nil {
				p.wait(bg, nil)
			}
		}
		if p, err := c.send(OpClose, &HandleParams{Handle: h}); err == nil {
			p.wait(bg, nil)
		}
		if err := open.wait(bg, nil); err != nil {
			return err
		}
		return writeErr
	}
	stamp, err := c.send(OpFsetstat, &FsetstatParams{Handle: h, Attrs: Attrs{Mode: &mode, Mtime: toTime(mtime)}})
	if err != nil {
		return err
	}
	rename, err := c.send(OpRenameat, &TwoNamesParams{OldDir: dir, OldName: part, NewDir: dir, NewName: name})
	if err != nil {
		return err
	}
	closeP, err := c.send(OpClose, &HandleParams{Handle: h})
	if err != nil {
		return err
	}
	for _, p := range []*pending{open, stamp, rename, closeP} {
		if err := p.wait(bg, nil); err != nil {
			return err
		}
	}
	rep.finish()
	return nil
}

// writeFrom pipelines writes of f's [offset, size) to h at the same
// offsets, sent in offset order with Outstanding replies awaited at a time.
func (c *Client) writeFrom(ctx context.Context, f *os.File, h Handle, offset, size int64, rep *reporter) error {
	step := int64(chunk(c.hello.MaxWrite))
	p := newPipeline(ctx, Outstanding)
	for off := offset; off < size && !p.failed(); off += step {
		n := min(step, size-off)
		buf := make([]byte, n)
		m, err := f.ReadAt(buf, off)
		if err != nil && int64(m) < n {
			p.fail(err)
			break
		}
		if !p.acquire() {
			break
		}
		pend, err := c.send(OpWrite, &WriteParams{Handle: h, Offset: uint64(off), Data: buf})
		if err != nil {
			p.release()
			p.fail(err)
			break
		}
		p.go_(func(ctx context.Context) error {
			if err := pend.wait(ctx, nil); err != nil {
				return err
			}
			rep.add(n)
			return nil
		})
	}
	return p.wait()
}

// GetTree copies the remote directory to local (created if missing): one
// tree request lists everything, then files transfer TreeConcurrency at a
// time with Outstanding requests across them. Symlinks are recreated;
// other special files are skipped.
func (c *Client) GetTree(ctx context.Context, remote []string, local string, progress Progress) error {
	progress = serial(progress)
	dir, err := c.WalkPath(ctx, RootHandle, remote)
	if err != nil {
		return err
	}
	defer c.CloseHandle(ctx, dir)
	if err := os.MkdirAll(local, fs.FileMode(DefaultMkdirMode)); err != nil {
		return err
	}
	root, err := os.OpenRoot(local)
	if err != nil {
		return err
	}
	defer root.Close()
	var entries []Entry
	if err := c.Tree(ctx, dir, 0, WantTransfer, func(e Entry) error {
		entries = append(entries, e)
		return nil
	}); err != nil {
		return err
	}
	if err := checkTree(entries); err != nil {
		return err
	}
	// Directories first, in order, so every file has its parent; then
	// files concurrently; then directory modes, children before parents.
	var dirs []Entry
	for _, e := range entries {
		if e.Attrs.Type == TypeDirectory {
			if err := root.MkdirAll(filepath.Join(e.Components...), fs.FileMode(DefaultMkdirMode)); err != nil {
				return err
			}
			dirs = append(dirs, e)
		}
	}
	// Directory handles for the parents, opened on demand and shared.
	handles := &dirHandles{c: c, root: dir, open: map[string]Handle{}}
	defer handles.closeAll(context.WithoutCancel(ctx))
	p := newPipeline(ctx, TreeConcurrency)
	for _, e := range entries {
		if p.failed() {
			break
		}
		e := e
		target := filepath.Join(e.Components...)
		parent := e.Components[:len(e.Components)-1]
		name := e.Components[len(e.Components)-1]
		remotePath := filepath.ToSlash(filepath.Join(append(append([]string{}, remote...), e.Components...)...))
		switch e.Attrs.Type {
		case TypeRegular:
			p.run(func(ctx context.Context) error {
				d, err := handles.get(ctx, parent)
				if err != nil {
					return err
				}
				return c.getFile(ctx, d, name, remotePath, &e.Attrs, root, target, progress)
			})
		case TypeSymlink:
			p.run(func(ctx context.Context) error {
				d, err := handles.get(ctx, parent)
				if err != nil {
					return err
				}
				t, err := c.Readlink(ctx, d, name)
				if err != nil {
					return err
				}
				root.Remove(target)
				return root.Symlink(t, target)
			})
		case TypeDirectory:
		default:
			if progress != nil {
				progress(remotePath+" (skipped: not a regular file)", 0, 0)
			}
		}
	}
	if err := p.wait(); err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		m := dirs[i].Attrs.Mode
		p := filepath.Join(dirs[i].Components...)
		// Lstat: only a directory this transfer made gets the mode, never
		// whatever a symlink in its place would lead to.
		if st, err := root.Lstat(p); m != nil && err == nil && st.IsDir() {
			root.Chmod(p, fs.FileMode(*m&0o777))
		}
	}
	return nil
}

// checkTree refuses a tree listing that could make GetTree write
// somewhere other than a fresh copy of it: every entry's parent must be a
// directory listed before it, and no path may appear twice (a directory
// later replaced by a symlink, say).
func checkTree(entries []Entry) error {
	seen := map[string]bool{}
	dirs := map[string]bool{"": true}
	for _, e := range entries {
		if len(e.Components) == 0 {
			return fmt.Errorf("%w: tree entry with no path", ErrProtocol)
		}
		p := strings.Join(e.Components, "/")
		parent := strings.Join(e.Components[:len(e.Components)-1], "/")
		if seen[p] {
			return fmt.Errorf("%w: tree lists %q twice", ErrProtocol, p)
		}
		if !dirs[parent] {
			return fmt.Errorf("%w: tree lists %q before its directory", ErrProtocol, p)
		}
		seen[p] = true
		if e.Attrs.Type == TypeDirectory {
			dirs[p] = true
		}
	}
	return nil
}

// dirHandles caches remote directory handles by path during a tree
// transfer.
type dirHandles struct {
	c    *Client
	root Handle
	mu   sync.Mutex
	open map[string]Handle
}

func (d *dirHandles) get(ctx context.Context, comps []string) (Handle, error) {
	if len(comps) == 0 {
		return d.root, nil
	}
	key := filepath.Join(comps...)
	d.mu.Lock()
	defer d.mu.Unlock()
	if h, ok := d.open[key]; ok {
		return h, nil
	}
	h, err := d.c.WalkPath(ctx, d.root, comps)
	if err != nil {
		return 0, err
	}
	d.open[key] = h
	return h, nil
}

func (d *dirHandles) closeAll(ctx context.Context) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, h := range d.open {
		d.c.CloseHandle(ctx, h)
	}
	d.open = map[string]Handle{}
}

// PutTree copies the local directory to the remote components (created if
// missing). Symlinks are recreated; other special files are skipped.
func (c *Client) PutTree(ctx context.Context, local string, remote []string, progress Progress) error {
	progress = serial(progress)
	if len(remote) > 0 {
		parent, err := c.WalkPath(ctx, RootHandle, remote[:len(remote)-1])
		if err != nil {
			return err
		}
		if err := c.Mkdir(ctx, parent, remote[len(remote)-1], 0); err != nil && !errors.Is(err, &Error{Code: CodeFileAlreadyExists}) {
			c.CloseHandle(ctx, parent)
			return err
		}
		c.CloseHandle(ctx, parent)
	}
	root, err := c.WalkPath(ctx, RootHandle, remote)
	if err != nil {
		return err
	}
	defer c.CloseHandle(ctx, root)
	handles := &dirHandles{c: c, root: root, open: map[string]Handle{}}
	defer handles.closeAll(context.WithoutCancel(ctx))
	p := newPipeline(ctx, TreeConcurrency)
	type dirMode struct {
		comps []string
		mode  uint32
	}
	var dirs []dirMode
	err = filepath.WalkDir(local, func(path string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p.failed() {
			return fs.SkipAll
		}
		rel, err := filepath.Rel(local, path)
		if err != nil || rel == "." {
			return err
		}
		comps := splitLocal(rel)
		if len(comps) > MaxTreeDepth {
			return fmt.Errorf("%w: %s", ErrPathDepth, path)
		}
		parent, name := comps[:len(comps)-1], comps[len(comps)-1]
		info, err := de.Info()
		if err != nil {
			return err
		}
		switch {
		case de.IsDir():
			d, err := handles.get(ctx, parent)
			if err != nil {
				return err
			}
			if err := c.Mkdir(ctx, d, name, uint32(info.Mode().Perm())|0o700); err != nil && !errors.Is(err, &Error{Code: CodeFileAlreadyExists}) {
				return err
			}
			dirs = append(dirs, dirMode{comps, uint32(info.Mode().Perm())})
		case info.Mode().IsRegular():
			p.run(func(ctx context.Context) error {
				d, err := handles.get(ctx, parent)
				if err != nil {
					return err
				}
				return c.putFile(ctx, path, info, d, name, progress)
			})
		case info.Mode()&fs.ModeSymlink != 0:
			p.run(func(ctx context.Context) error {
				d, err := handles.get(ctx, parent)
				if err != nil {
					return err
				}
				t, err := os.Readlink(path)
				if err != nil {
					return err
				}
				c.Unlink(ctx, d, name, 0)
				return c.Symlink(ctx, d, name, t)
			})
		default:
			if progress != nil {
				progress(path+" (skipped: not a regular file)", 0, 0)
			}
		}
		return nil
	})
	if werr := p.wait(); err == nil {
		err = werr
	}
	if err != nil {
		return err
	}
	// Directory modes last, children before parents, through a handle so
	// the name is never re-resolved.
	for i := len(dirs) - 1; i >= 0; i-- {
		h, err := c.WalkPath(ctx, root, dirs[i].comps)
		if err != nil {
			return err
		}
		mode := dirs[i].mode
		err = c.Fsetstat(ctx, h, Attrs{Mode: &mode})
		c.CloseHandle(ctx, h)
		if err != nil {
			return err
		}
	}
	return nil
}

// splitLocal splits a relative local path into components.
func splitLocal(rel string) []string {
	var out []string
	for _, p := range strings.Split(filepath.ToSlash(rel), "/") {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}

// RemoveTree removes the directory named by comps and everything under it:
// one tree request lists it, then entries are unlinked one depth at a
// time, deepest first, TreeConcurrency at a time. A non-directory is
// removed as a file.
func (c *Client) RemoveTree(ctx context.Context, comps []string) error {
	if len(comps) == 0 {
		return fmt.Errorf("%w: the root", ErrNotRegular)
	}
	parent, name := comps[:len(comps)-1], comps[len(comps)-1]
	pd, err := c.WalkPath(ctx, RootHandle, parent)
	if err != nil {
		return err
	}
	defer c.CloseHandle(ctx, pd)
	a, err := c.Stat(ctx, pd, name, WantType)
	if err != nil {
		return err
	}
	if a.Type != TypeDirectory {
		return c.Unlink(ctx, pd, name, 0)
	}
	top, err := c.Walk(ctx, pd, name)
	if err != nil {
		return err
	}
	byDepth := map[int][]Entry{}
	deepest := 0
	err = c.Tree(ctx, top, 0, WantType, func(e Entry) error {
		d := len(e.Components)
		byDepth[d] = append(byDepth[d], e)
		deepest = max(deepest, d)
		return nil
	})
	if err != nil {
		c.CloseHandle(ctx, top)
		return err
	}
	handles := &dirHandles{c: c, root: top, open: map[string]Handle{}}
	for d := deepest; d >= 1; d-- {
		p := newPipeline(ctx, TreeConcurrency)
		for _, e := range byDepth[d] {
			e := e
			p.run(func(ctx context.Context) error {
				dir, err := handles.get(ctx, e.Components[:len(e.Components)-1])
				if err != nil {
					return err
				}
				flags := uint32(0)
				if e.Attrs.Type == TypeDirectory {
					flags = UnlinkRemoveDir
				}
				return c.Unlink(ctx, dir, e.Components[len(e.Components)-1], flags)
			})
		}
		if err := p.wait(); err != nil {
			handles.closeAll(context.WithoutCancel(ctx))
			c.CloseHandle(context.WithoutCancel(ctx), top)
			return err
		}
		// The handles of this depth's directories are gone with them.
		handles.closeAll(ctx)
	}
	c.CloseHandle(ctx, top)
	return c.Unlink(ctx, pd, name, UnlinkRemoveDir)
}

// serial makes p safe to call from the transfer's goroutines: calls are
// made one at a time, as Progress promises. nil stays nil.
func serial(p Progress) Progress {
	if p == nil {
		return nil
	}
	var mu sync.Mutex
	return func(path string, done, total int64) {
		mu.Lock()
		defer mu.Unlock()
		p(path, done, total)
	}
}
