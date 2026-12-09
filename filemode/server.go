package filemode

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Options configures Serve. The server is handed an open directory for the
// permitted root and nothing else; every operation resolves relative to a
// handle derived from it.
type Options struct {
	// Root is the permitted root directory, open. Serve does not close it.
	Root *os.File
	// ReadOnly refuses every writing operation with write_protect
	// (sftp-server -R).
	ReadOnly bool
	// Allow, when non-empty, is the only operations served; Deny is
	// applied first (sftp-server -p and -P). Both are op names.
	Allow, Deny []string
	// MaxRead, MaxWrite and MaxHandles override the defaults when non-zero.
	MaxRead, MaxWrite, MaxHandles uint32
	// Log receives debug lines; nil discards.
	Log *slog.Logger
}

// errCopyFallback tells copyData to use the read/write loop.
var errCopyFallback = errors.New("filemode: no kernel copy")

// handle is one open file or directory.
type handle struct {
	f       *os.File
	dir     bool
	appends bool          // opened with AccessAppend: writes go to the end
	pending []fs.DirEntry // readdir entries read from the OS, not yet sent
	done    bool          // readdir reached the end
}

// server is one channel's state.
type server struct {
	opts    Options
	hello   Hello
	rw      io.ReadWriteCloser
	log     *slog.Logger
	names   names
	handles map[Handle]*handle
	next    Handle
}

// Serve runs the file protocol on rw until it ends or ctx is done. It
// sends the hello first, then answers requests in order; a malformed frame
// ends the channel.
func Serve(ctx context.Context, rw io.ReadWriteCloser, opts Options) error {
	if opts.Root == nil {
		return errors.New("filemode: Serve needs a root directory")
	}
	s := &server{opts: opts, rw: rw, log: opts.Log, handles: map[Handle]*handle{}, next: RootHandle + 1}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	s.handles[RootHandle] = &handle{f: opts.Root, dir: true}
	s.hello = s.makeHello()
	defer s.closeAll()
	stop := context.AfterFunc(ctx, func() { rw.Close() })
	defer stop()
	defer rw.Close()
	if err := s.reply(&Reply{ID: helloID, Result: must(Marshal(&s.hello))}); err != nil {
		return err
	}
	for {
		var req Request
		if err := ReadFrame(rw, &req); err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		if err := s.handle(&req); err != nil {
			return err
		}
	}
}

func must(p Params, err error) Params {
	if err != nil {
		panic(err)
	}
	return p
}

// makeHello advertises the limits and the operations policy leaves.
func (s *server) makeHello() Hello {
	h := Hello{Version: Version, MaxRead: s.opts.MaxRead, MaxWrite: s.opts.MaxWrite, MaxHandles: s.opts.MaxHandles, Attrs: AttrKeys, ReadOnly: s.opts.ReadOnly}
	if h.MaxRead == 0 || h.MaxRead > DefaultMaxRead {
		h.MaxRead = DefaultMaxRead
	}
	if h.MaxWrite == 0 || h.MaxWrite > DefaultMaxWrite {
		h.MaxWrite = DefaultMaxWrite
	}
	if h.MaxHandles == 0 {
		h.MaxHandles = DefaultMaxHandles
	}
	for _, op := range Ops {
		if s.permitted(op) == nil && !(s.opts.ReadOnly && Writes(op)) {
			h.Ops = append(h.Ops, op)
		}
	}
	return h
}

// permitted applies the deny and allow lists (deny first).
func (s *server) permitted(op string) *Error {
	if slices.Contains(s.opts.Deny, op) || (len(s.opts.Allow) > 0 && !slices.Contains(s.opts.Allow, op)) {
		return &Error{Code: CodeOpDenied, Msg: op + " is not permitted on this server"}
	}
	return nil
}

// errReadOnly is the refusal of a writing operation in read-only mode.
var errReadOnly = &Error{Code: CodeWriteProtect, Msg: "server is read-only"}

func (s *server) closeAll() {
	for id, h := range s.handles {
		if id != RootHandle {
			h.f.Close()
		}
	}
}

func (s *server) reply(r *Reply) error { return WriteFrame(s.rw, r) }

// handle answers one request.
func (s *server) handle(req *Request) error {
	result, err := s.dispatch(req)
	if errors.Is(err, errStreamed) {
		return nil
	}
	if err != nil {
		var e *Error
		if !errors.As(err, &e) {
			e = osError(err)
		}
		s.log.Debug("file op failed", "op", req.Op, "id", req.ID, "code", CodeName(e.Code), "msg", e.Msg)
		return s.reply(&Reply{ID: req.ID, Code: e.Code, Msg: e.Msg})
	}
	if result == nil {
		return s.reply(&Reply{ID: req.ID})
	}
	p, err := Marshal(result)
	if err != nil {
		return err
	}
	return s.reply(&Reply{ID: req.ID, Result: p})
}

// dispatch runs one operation; a nil result with a nil error is an empty
// success reply. Tree writes its own replies and returns errStreamed.
func (s *server) dispatch(req *Request) (any, error) {
	if !slices.Contains(Ops, req.Op) {
		return nil, &Error{Code: CodeOpUnsupported, Msg: "unknown operation " + req.Op}
	}
	if e := s.permitted(req.Op); e != nil {
		return nil, e
	}
	if s.opts.ReadOnly && Writes(req.Op) {
		return nil, errReadOnly
	}
	switch req.Op {
	case OpWalk:
		var p WalkParams
		return s.walk(&p, decode(req, &p))
	case OpOpenat:
		var p OpenatParams
		return s.openat(&p, decode(req, &p))
	case OpRead:
		var p ReadParams
		return s.read(&p, decode(req, &p))
	case OpWrite:
		var p WriteParams
		return nil, s.write(&p, decode(req, &p))
	case OpClose:
		var p HandleParams
		return nil, s.close(&p, decode(req, &p))
	case OpStat:
		var p StatParams
		return s.stat(&p, decode(req, &p))
	case OpFstat:
		var p HandleParams
		return s.fstat(&p, decode(req, &p))
	case OpFsetstat:
		var p FsetstatParams
		return nil, s.fsetstat(&p, decode(req, &p))
	case OpReaddir:
		var p ReaddirParams
		return s.readdir(&p, decode(req, &p))
	case OpMkdirat:
		var p MkdiratParams
		return nil, s.mkdirat(&p, decode(req, &p))
	case OpUnlinkat:
		var p UnlinkatParams
		return nil, s.unlinkat(&p, decode(req, &p))
	case OpRenameat:
		var p TwoNamesParams
		return nil, s.twoNames(&p, decode(req, &p), unix.Renameat)
	case OpLinkat:
		var p TwoNamesParams
		return nil, s.twoNames(&p, decode(req, &p), func(a int, b string, c int, d string) error { return unix.Linkat(a, b, c, d, 0) })
	case OpSymlinkat:
		var p SymlinkatParams
		return nil, s.symlinkat(&p, decode(req, &p))
	case OpReadlinkat:
		var p NameParams
		return s.readlinkat(&p, decode(req, &p))
	case OpFsync:
		var p HandleParams
		return nil, s.fsync(&p, decode(req, &p))
	case OpStatvfs:
		var p HandleParams
		return s.statvfs(&p, decode(req, &p))
	case OpCopyData:
		var p CopyDataParams
		return s.copyData(&p, decode(req, &p))
	case OpTree:
		var p TreeParams
		return nil, s.tree(req.ID, &p, decode(req, &p))
	}
	return nil, &Error{Code: CodeOpUnsupported, Msg: req.Op}
}

// decode parses params; the error becomes bad_message.
func decode(req *Request, v any) error {
	if err := Unmarshal(req.Params, v); err != nil {
		return &Error{Code: CodeBadMessage, Msg: err.Error()}
	}
	return nil
}

// errStreamed marks an operation that wrote its own replies.
var errStreamed = errors.New("filemode: replies already written")

var (
	errNotDir   = &Error{Code: CodeNotADirectory, Msg: "handle is not a directory"}
	errIsDir    = &Error{Code: CodeFileIsADirectory, Msg: "handle is a directory"}
	errRoot     = &Error{Code: CodeInvalidParameter, Msg: "the root handle cannot be closed"}
	errHandleIn = &Error{Code: CodeInvalidParameter, Msg: "handle id already in use"}
	errHandleID = &Error{Code: CodeInvalidParameter, Msg: "handle id 0 is the root"}
)

// lookup returns a handle or invalid_handle.
func (s *server) lookup(id Handle) (*handle, error) {
	h, ok := s.handles[id]
	if !ok {
		return nil, &Error{Code: CodeInvalidHandle, Msg: fmt.Sprintf("handle %d", id)}
	}
	return h, nil
}

func (s *server) dirHandle(id Handle) (*handle, error) {
	h, err := s.lookup(id)
	if err != nil {
		return nil, err
	}
	if !h.dir {
		return nil, errNotDir
	}
	return h, nil
}

func (s *server) fileHandle(id Handle) (*handle, error) {
	h, err := s.lookup(id)
	if err != nil {
		return nil, err
	}
	if h.dir {
		return nil, errIsDir
	}
	return h, nil
}

// reserve checks a requested handle id, or picks one, without inserting.
func (s *server) reserve(want *Handle) (Handle, error) {
	if uint32(len(s.handles)) >= s.hello.MaxHandles {
		return 0, &Error{Code: CodeTooManyHandles, Msg: fmt.Sprintf("%d handles open", len(s.handles))}
	}
	if want != nil {
		if *want == RootHandle {
			return 0, errHandleID
		}
		if _, used := s.handles[*want]; used {
			return 0, errHandleIn
		}
		return *want, nil
	}
	for {
		id := s.next
		s.next++
		if s.next == RootHandle {
			s.next++
		}
		if _, used := s.handles[id]; !used && id != RootHandle {
			return id, nil
		}
	}
}

func fd(h *handle) int { return int(h.f.Fd()) }

// walk opens a directory handle for a component list under dir; the names
// are opened one by one, each beneath the previous.
func (s *server) walk(p *WalkParams, perr error) (any, error) {
	if perr != nil {
		return nil, perr
	}
	dir, err := s.dirHandle(p.Dir)
	if err != nil {
		return nil, err
	}
	if len(p.Names) > MaxWalk {
		return nil, &Error{Code: CodeInvalidParameter, Msg: fmt.Sprintf("walk of %d names exceeds %d", len(p.Names), MaxWalk)}
	}
	for _, n := range p.Names {
		if err := validName(n); err != nil {
			return nil, err
		}
	}
	id, err := s.reserve(p.Handle)
	if err != nil {
		return nil, err
	}
	cur, err := unix.Dup(fd(dir))
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(cur)
	for _, n := range p.Names {
		nfd, err := openBeneath(cur, n, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		unix.Close(cur)
		if err != nil {
			if codeOf(err) == CodeNoSuchFile {
				return nil, &Error{Code: CodeNoSuchPath, Msg: n + ": " + syscall.ENOENT.Error()}
			}
			return nil, err
		}
		cur = nfd
	}
	s.handles[id] = &handle{f: os.NewFile(uintptr(cur), strings.Join(p.Names, "/")), dir: true}
	return &HandleResult{Handle: id}, nil
}

// openat opens one component under a directory handle.
func (s *server) openat(p *OpenatParams, perr error) (any, error) {
	if perr != nil {
		return nil, perr
	}
	dir, err := s.dirHandle(p.Dir)
	if err != nil {
		return nil, err
	}
	if err := validName(p.Name); err != nil {
		return nil, err
	}
	if p.Access&^accessKnown != 0 {
		return nil, &Error{Code: CodeInvalidParameter, Msg: fmt.Sprintf("unknown access bits %#x", p.Access&^accessKnown)}
	}
	if s.opts.ReadOnly && p.Access&accessWrites != 0 {
		return nil, errReadOnly
	}
	flags := unix.O_RDONLY
	switch {
	case p.Access&AccessWrite != 0 && p.Access&AccessRead != 0:
		flags = unix.O_RDWR
	case p.Access&(AccessWrite|AccessAppend) != 0:
		flags = unix.O_WRONLY
	}
	for bit, f := range map[uint32]int{AccessAppend: unix.O_APPEND, AccessCreate: unix.O_CREAT, AccessTruncate: unix.O_TRUNC, AccessExcl: unix.O_EXCL, AccessDirectory: unix.O_DIRECTORY, AccessNoFollow: unix.O_NOFOLLOW} {
		if p.Access&bit != 0 {
			flags |= f
		}
	}
	mode := uint32(DefaultCreateMode)
	if p.Mode != nil {
		mode = *p.Mode & modeBits
	}
	id, err := s.reserve(p.Handle)
	if err != nil {
		return nil, err
	}
	// O_NONBLOCK so a FIFO or device cannot stall the open; cleared again
	// once the file is known to be regular or a directory.
	nfd, err := openBeneath(fd(dir), p.Name, flags|unix.O_NONBLOCK, mode)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(nfd, &st); err != nil {
		unix.Close(nfd)
		return nil, err
	}
	t := typeOf(uint32(st.Mode))
	if t != TypeRegular && t != TypeDirectory {
		unix.Close(nfd)
		return nil, &Error{Code: CodeOpUnsupported, Msg: "only regular files and directories can be opened"}
	}
	if err := unix.SetNonblock(nfd, false); err != nil {
		unix.Close(nfd)
		return nil, err
	}
	s.handles[id] = &handle{f: os.NewFile(uintptr(nfd), p.Name), dir: t == TypeDirectory, appends: p.Access&AccessAppend != 0}
	return &HandleResult{Handle: id}, nil
}

// read completes a read of at most max_read bytes unless the file ends.
func (s *server) read(p *ReadParams, perr error) (any, error) {
	if perr != nil {
		return nil, perr
	}
	h, err := s.fileHandle(p.Handle)
	if err != nil {
		return nil, err
	}
	if p.Len > s.hello.MaxRead {
		return nil, &Error{Code: CodeInvalidParameter, Msg: fmt.Sprintf("read of %d exceeds max_read %d", p.Len, s.hello.MaxRead)}
	}
	buf := make([]byte, p.Len)
	n, err := h.f.ReadAt(buf, int64(p.Offset))
	res := &DataResult{Data: buf[:n]}
	switch {
	case errors.Is(err, io.EOF):
		res.EOF = true
	case err != nil:
		return nil, err
	}
	return res, nil
}

// write completes a write of at most max_write bytes.
func (s *server) write(p *WriteParams, perr error) error {
	if perr != nil {
		return perr
	}
	h, err := s.fileHandle(p.Handle)
	if err != nil {
		return err
	}
	if uint64(len(p.Data)) > uint64(s.hello.MaxWrite) {
		return &Error{Code: CodeInvalidParameter, Msg: fmt.Sprintf("write of %d exceeds max_write %d", len(p.Data), s.hello.MaxWrite)}
	}
	if h.appends {
		_, err = h.f.Write(p.Data)
	} else {
		_, err = h.f.WriteAt(p.Data, int64(p.Offset))
	}
	return err
}

func (s *server) close(p *HandleParams, perr error) error {
	if perr != nil {
		return perr
	}
	if p.Handle == RootHandle {
		return errRoot
	}
	h, err := s.lookup(p.Handle)
	if err != nil {
		return err
	}
	delete(s.handles, p.Handle)
	return h.f.Close()
}

// stat is lstat of one component: a symlink reports itself.
func (s *server) stat(p *StatParams, perr error) (any, error) {
	if perr != nil {
		return nil, perr
	}
	dir, err := s.dirHandle(p.Dir)
	if err != nil {
		return nil, err
	}
	if err := validName(p.Name); err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(fd(dir), p.Name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	return &AttrsResult{Attrs: s.names.attrsOf(&st, p.Want)}, nil
}

func (s *server) fstat(p *HandleParams, perr error) (any, error) {
	if perr != nil {
		return nil, perr
	}
	h, err := s.lookup(p.Handle)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd(h), &st); err != nil {
		return nil, err
	}
	return &AttrsResult{Attrs: s.names.attrsOf(&st, p.Want)}, nil
}

// fsetstat sets mode, atime and mtime on a handle; other keys are refused.
func (s *server) fsetstat(p *FsetstatParams, perr error) error {
	if perr != nil {
		return perr
	}
	h, err := s.lookup(p.Handle)
	if err != nil {
		return err
	}
	a := &p.Attrs
	if a.Size != nil || a.Alloc != nil || a.Owner != nil || a.Group != nil || a.Ctime != nil || a.Btime != nil || a.Nlink != nil {
		return &Error{Code: CodeInvalidParameter, Msg: "fsetstat sets only mode, atime and mtime"}
	}
	if a.Mode != nil {
		if err := unix.Fchmod(fd(h), *a.Mode&modeBits); err != nil {
			return err
		}
	}
	if a.Atime != nil || a.Mtime != nil {
		var st unix.Stat_t
		if err := unix.Fstat(fd(h), &st); err != nil {
			return err
		}
		ts := []unix.Timespec{st.Atim, st.Mtim}
		if a.Atime != nil {
			ts[0] = unix.Timespec{Sec: a.Atime.Sec, Nsec: int64(a.Atime.Nsec)}
		}
		if a.Mtime != nil {
			ts[1] = unix.Timespec{Sec: a.Mtime.Sec, Nsec: int64(a.Mtime.Nsec)}
		}
		if err := futimens(fd(h), ts); err != nil {
			return err
		}
	}
	return nil
}

// budget clamps a page budget.
func budget(b uint32) int {
	switch {
	case b == 0:
		return DefaultPageBudget
	case b > MaxPageBudget:
		return MaxPageBudget
	}
	return int(b)
}

// readdir returns the next page of a directory handle.
func (s *server) readdir(p *ReaddirParams, perr error) (any, error) {
	if perr != nil {
		return nil, perr
	}
	h, err := s.dirHandle(p.Handle)
	if err != nil {
		return nil, err
	}
	limit := budget(p.Budget)
	res := &EntriesResult{Entries: []Entry{}}
	size := 0
	for size < limit {
		if len(h.pending) == 0 && !h.done {
			ents, err := h.f.ReadDir(readdirBatch)
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
			if len(ents) == 0 {
				h.done = true
			}
			h.pending = ents
		}
		if len(h.pending) == 0 {
			break
		}
		de := h.pending[0]
		h.pending = h.pending[1:]
		var st unix.Stat_t
		if err := unix.Fstatat(fd(h), de.Name(), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue // removed between the listing and the stat
		}
		e := Entry{Name: de.Name(), Attrs: s.names.attrsOf(&st, p.Want)}
		res.Entries = append(res.Entries, e)
		size += entrySize(&e)
	}
	res.EndOfList = h.done && len(h.pending) == 0
	return res, nil
}

// entrySize is an entry's encoded size, for the page budget.
func entrySize(e *Entry) int {
	b, err := encMode.Marshal(e)
	if err != nil {
		return 0
	}
	return len(b)
}

func (s *server) mkdirat(p *MkdiratParams, perr error) error {
	if perr != nil {
		return perr
	}
	dir, err := s.dirHandle(p.Dir)
	if err != nil {
		return err
	}
	if err := validName(p.Name); err != nil {
		return err
	}
	mode := uint32(DefaultMkdirMode)
	if p.Mode != nil {
		mode = *p.Mode & modeBits
	}
	return unix.Mkdirat(fd(dir), p.Name, mode)
}

func (s *server) unlinkat(p *UnlinkatParams, perr error) error {
	if perr != nil {
		return perr
	}
	dir, err := s.dirHandle(p.Dir)
	if err != nil {
		return err
	}
	if err := validName(p.Name); err != nil {
		return err
	}
	if p.Flags&^UnlinkRemoveDir != 0 {
		return &Error{Code: CodeInvalidParameter, Msg: "unknown unlinkat flags"}
	}
	flags := 0
	if p.Flags&UnlinkRemoveDir != 0 {
		flags = unix.AT_REMOVEDIR
	}
	return unix.Unlinkat(fd(dir), p.Name, flags)
}

// twoNames runs renameat or linkat: both names are single components under
// directory handles, so neither follows a symlink and neither can leave
// the root.
func (s *server) twoNames(p *TwoNamesParams, perr error, call func(int, string, int, string) error) error {
	if perr != nil {
		return perr
	}
	old, err := s.dirHandle(p.OldDir)
	if err != nil {
		return err
	}
	nw, err := s.dirHandle(p.NewDir)
	if err != nil {
		return err
	}
	if err := validName(p.OldName); err != nil {
		return err
	}
	if err := validName(p.NewName); err != nil {
		return err
	}
	return call(fd(old), p.OldName, fd(nw), p.NewName)
}

// symlinkat creates a link; the target is link content the server never
// interprets (following it later is what the resolution rules constrain).
func (s *server) symlinkat(p *SymlinkatParams, perr error) error {
	if perr != nil {
		return perr
	}
	dir, err := s.dirHandle(p.Dir)
	if err != nil {
		return err
	}
	if err := validName(p.Name); err != nil {
		return err
	}
	if p.Target == "" || len(p.Target) > MaxTargetLen || strings.IndexByte(p.Target, 0) >= 0 {
		return &Error{Code: CodeInvalidParameter, Msg: "bad symlink target"}
	}
	return unix.Symlinkat(p.Target, fd(dir), p.Name)
}

func (s *server) readlinkat(p *NameParams, perr error) (any, error) {
	if perr != nil {
		return nil, perr
	}
	dir, err := s.dirHandle(p.Dir)
	if err != nil {
		return nil, err
	}
	if err := validName(p.Name); err != nil {
		return nil, err
	}
	buf := make([]byte, MaxTargetLen+1)
	n, err := unix.Readlinkat(fd(dir), p.Name, buf)
	if err != nil {
		return nil, err
	}
	if n > MaxTargetLen {
		return nil, &Error{Code: CodeInvalidParameter, Msg: "symlink target too long"}
	}
	return &TargetResult{Target: string(buf[:n])}, nil
}

func (s *server) fsync(p *HandleParams, perr error) error {
	if perr != nil {
		return perr
	}
	h, err := s.lookup(p.Handle)
	if err != nil {
		return err
	}
	return h.f.Sync()
}

func (s *server) statvfs(p *HandleParams, perr error) (any, error) {
	if perr != nil {
		return nil, perr
	}
	h, err := s.lookup(p.Handle)
	if err != nil {
		return nil, err
	}
	return statvfs(fd(h))
}

// copyData copies between two file handles on the server, with the
// kernel's copy where it has one and a read/write loop otherwise.
func (s *server) copyData(p *CopyDataParams, perr error) (any, error) {
	if perr != nil {
		return nil, perr
	}
	src, err := s.fileHandle(p.Src)
	if err != nil {
		return nil, err
	}
	dst, err := s.fileHandle(p.Dst)
	if err != nil {
		return nil, err
	}
	if dst.appends {
		return nil, &Error{Code: CodeInvalidParameter, Msg: "destination was opened for append"}
	}
	n := p.Len
	if n == 0 {
		var st unix.Stat_t
		if err := unix.Fstat(fd(src), &st); err != nil {
			return nil, err
		}
		if uint64(st.Size) > p.SrcOff {
			n = uint64(st.Size) - p.SrcOff
		}
	}
	if n > MaxCopy || p.SrcOff > MaxCopy || p.DstOff > MaxCopy {
		return nil, &Error{Code: CodeInvalidParameter, Msg: "copy range too large"}
	}
	if p.Src == p.Dst && p.SrcOff < p.DstOff+n && p.DstOff < p.SrcOff+n {
		return nil, &Error{Code: CodeInvalidParameter, Msg: "overlapping ranges in one file"}
	}
	done, err := copyRange(fd(src), int64(p.SrcOff), fd(dst), int64(p.DstOff), int64(n))
	if err == nil {
		return &CountResult{N: uint64(done)}, nil
	}
	if !errors.Is(err, errCopyFallback) {
		return nil, err
	}
	buf := make([]byte, copyChunk)
	var total uint64
	for total < n {
		chunk := uint64(len(buf))
		if n-total < chunk {
			chunk = n - total
		}
		m, rerr := src.f.ReadAt(buf[:chunk], int64(p.SrcOff+total))
		if m > 0 {
			if _, werr := dst.f.WriteAt(buf[:m], int64(p.DstOff+total)); werr != nil {
				return nil, werr
			}
			total += uint64(m)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
	}
	return &CountResult{N: total}, nil
}

// tree streams a subtree's entries, parents before children, in pages of
// the budget; the last reply carries end_of_list. Symlinks are listed, not
// followed; a subdirectory that cannot be opened is listed without its
// children.
func (s *server) tree(id uint32, p *TreeParams, perr error) error {
	if perr != nil {
		return perr
	}
	dir, err := s.dirHandle(p.Dir)
	if err != nil {
		return err
	}
	depth := int(p.Depth)
	if depth == 0 || depth > MaxTreeDepth {
		depth = MaxTreeDepth
	}
	w := &treeWriter{s: s, id: id, limit: budget(p.Budget)}
	if err := w.walk(fd(dir), nil, depth, p.Want); err != nil {
		return err
	}
	return w.flush(true)
}

// treeWriter accumulates tree entries and writes pages.
type treeWriter struct {
	s       *server
	id      uint32
	limit   int
	size    int
	entries []Entry
}

func (w *treeWriter) add(e Entry) error {
	w.entries = append(w.entries, e)
	w.size += entrySize(&e)
	if w.size >= w.limit {
		return w.flush(false)
	}
	return nil
}

func (w *treeWriter) flush(end bool) error {
	if w.entries == nil {
		w.entries = []Entry{}
	}
	res, err := Marshal(&EntriesResult{Entries: w.entries, EndOfList: end})
	if err != nil {
		return err
	}
	w.entries, w.size = nil, 0
	if err := w.s.reply(&Reply{ID: w.id, Result: res}); err != nil {
		return err
	}
	if !end {
		return nil
	}
	return errStreamed
}

// walk lists dirfd (not closed here) and recurses into subdirectories. The
// listing uses a fresh open of the same directory so the handle's own
// readdir position is untouched (a dup would share it).
func (w *treeWriter) walk(dirfd int, prefix []string, depth int, want uint32) error {
	lfd, err := reopenDir(dirfd)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(lfd), "tree")
	defer f.Close()
	for {
		ents, err := f.ReadDir(readdirBatch)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if len(ents) == 0 {
			return nil
		}
		for _, de := range ents {
			var st unix.Stat_t
			if err := unix.Fstatat(dirfd, de.Name(), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				continue
			}
			comps := append(append(make([]string, 0, len(prefix)+1), prefix...), de.Name())
			a := w.s.names.attrsOf(&st, want)
			if err := w.add(Entry{Components: comps, Attrs: a}); err != nil {
				return err
			}
			if a.Type == TypeDirectory && depth > 1 {
				sub, err := openBeneath(dirfd, de.Name(), unix.O_RDONLY|unix.O_DIRECTORY, 0)
				if err != nil {
					continue
				}
				err = w.walk(sub, comps, depth-1, want)
				unix.Close(sub)
				if err != nil {
					return err
				}
			}
		}
	}
}

// reopenDir opens the directory dirfd refers to once more, with its own
// position. "." relative to a directory descriptor follows no symlink.
func reopenDir(dirfd int) (int, error) {
	for {
		n, err := unix.Openat(dirfd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return n, err
	}
}
