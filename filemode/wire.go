package filemode

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"

	"github.com/katzenpost/noiseshell_go/frame"
)

// Errors of the codec.
var (
	// ErrFrameTooLarge: a frame's length prefix exceeds MaxFrame.
	ErrFrameTooLarge = errors.New("filemode: frame exceeds MaxFrame")
	// ErrProtocol is a malformed frame; the channel is closed.
	ErrProtocol = errors.New("filemode: protocol violation")
)

// Params is the encoded params or result map of a frame.
type Params = cbor.RawMessage

// Request is one client frame: {0: id, 1: op, ? 2: params}.
type Request struct {
	ID     uint32 `cbor:"0,keyasint"`
	Op     string `cbor:"1,keyasint"`
	Params Params `cbor:"2,keyasint,omitempty"`
}

// Reply is one server frame: {0: id, 1: code, ? 2: msg, ? 3: result}. The
// hello carries id 0 and is sent unsolicited once the channel is open.
type Reply struct {
	ID     uint32 `cbor:"0,keyasint"`
	Code   uint32 `cbor:"1,keyasint"`
	Msg    string `cbor:"2,keyasint,omitempty"`
	Result Params `cbor:"3,keyasint,omitempty"`
}

// Hello is the server's first reply: its limits and what it supports.
type Hello struct {
	Version    uint32   `cbor:"0,keyasint"`
	MaxRead    uint32   `cbor:"1,keyasint"`
	MaxWrite   uint32   `cbor:"2,keyasint"`
	MaxHandles uint32   `cbor:"3,keyasint"`
	Ops        []string `cbor:"4,keyasint"`
	Attrs      []uint8  `cbor:"5,keyasint"`
	ReadOnly   bool     `cbor:"6,keyasint,omitempty"`
}

// Time is a timestamp attribute: [sec, nsec].
type Time struct {
	_    struct{} `cbor:",toarray"`
	Sec  int64
	Nsec uint32
}

// Attrs are the SFTP v6 style attributes as a CBOR map with integer keys;
// nil pointers mean "not provided". Type is always present.
type Attrs struct {
	Type  uint8   `cbor:"1,keyasint"`
	Size  *uint64 `cbor:"2,keyasint,omitempty"`
	Alloc *uint64 `cbor:"3,keyasint,omitempty"`
	Owner *string `cbor:"4,keyasint,omitempty"`
	Group *string `cbor:"5,keyasint,omitempty"`
	Mode  *uint32 `cbor:"6,keyasint,omitempty"`
	Atime *Time   `cbor:"7,keyasint,omitempty"`
	Mtime *Time   `cbor:"8,keyasint,omitempty"`
	Ctime *Time   `cbor:"9,keyasint,omitempty"`
	Btime *Time   `cbor:"10,keyasint,omitempty"`
	Nlink *uint32 `cbor:"11,keyasint,omitempty"`
}

// Request params, one struct per op. Field names follow the spec's CDDL.

// WalkParams: walk{dir, names, ? handle} -> HandleResult.
type WalkParams struct {
	Dir    Handle   `cbor:"0,keyasint"`
	Names  []string `cbor:"1,keyasint"`
	Handle *Handle  `cbor:"2,keyasint,omitempty"`
}

// OpenatParams: openat{dir, name, access, ? mode, ? handle} -> HandleResult.
type OpenatParams struct {
	Dir    Handle  `cbor:"0,keyasint"`
	Name   string  `cbor:"1,keyasint"`
	Access uint32  `cbor:"2,keyasint"`
	Mode   *uint32 `cbor:"3,keyasint,omitempty"`
	Handle *Handle `cbor:"4,keyasint,omitempty"`
}

// HandleResult is the result of walk and openat.
type HandleResult struct {
	Handle Handle `cbor:"0,keyasint"`
}

// ReadParams: read{handle, offset, len} -> DataResult; a read of at most
// max_read bytes is complete unless it reaches the end of the file.
type ReadParams struct {
	Handle Handle `cbor:"0,keyasint"`
	Offset uint64 `cbor:"1,keyasint"`
	Len    uint32 `cbor:"2,keyasint"`
}

// DataResult carries read bytes; EOF is set when the read reached the end
// of the file (the data may be short or empty then).
type DataResult struct {
	Data []byte `cbor:"0,keyasint"`
	EOF  bool   `cbor:"1,keyasint,omitempty"`
}

// WriteParams: write{handle, offset, data} -> empty; a write of at most
// max_write bytes is complete.
type WriteParams struct {
	Handle Handle `cbor:"0,keyasint"`
	Offset uint64 `cbor:"1,keyasint"`
	Data   []byte `cbor:"2,keyasint"`
}

// HandleParams names one handle: close, fstat (with want), fsync, statvfs.
type HandleParams struct {
	Handle Handle `cbor:"0,keyasint"`
	Want   uint32 `cbor:"1,keyasint,omitempty"`
}

// StatParams: stat{dir, name, want} -> AttrsResult; lstat semantics (a
// symlink reports itself).
type StatParams struct {
	Dir  Handle `cbor:"0,keyasint"`
	Name string `cbor:"1,keyasint"`
	Want uint32 `cbor:"2,keyasint"`
}

// AttrsResult is the result of stat and fstat.
type AttrsResult struct {
	Attrs Attrs `cbor:"0,keyasint"`
}

// FsetstatParams: fsetstat{handle, attrs} sets mode, atime and mtime (the
// other keys are invalid_parameter).
type FsetstatParams struct {
	Handle Handle `cbor:"0,keyasint"`
	Attrs  Attrs  `cbor:"1,keyasint"`
}

// ReaddirParams: readdir{handle, want, ? budget} -> EntriesResult; pages
// continue from where the handle's previous readdir stopped.
type ReaddirParams struct {
	Handle Handle `cbor:"0,keyasint"`
	Want   uint32 `cbor:"1,keyasint"`
	Budget uint32 `cbor:"2,keyasint,omitempty"`
}

// Entry is one directory or tree entry. Readdir fills Name; tree fills
// Components, the path from the requested directory.
type Entry struct {
	Name       string   `cbor:"0,keyasint,omitempty"`
	Components []string `cbor:"1,keyasint,omitempty"`
	Attrs      Attrs    `cbor:"2,keyasint"`
}

// EntriesResult is a readdir page or one tree reply.
type EntriesResult struct {
	Entries   []Entry `cbor:"0,keyasint"`
	EndOfList bool    `cbor:"1,keyasint,omitempty"`
}

// MkdiratParams: mkdirat{dir, name, ? mode}.
type MkdiratParams struct {
	Dir  Handle  `cbor:"0,keyasint"`
	Name string  `cbor:"1,keyasint"`
	Mode *uint32 `cbor:"2,keyasint,omitempty"`
}

// UnlinkatParams: unlinkat{dir, name, flags}.
type UnlinkatParams struct {
	Dir   Handle `cbor:"0,keyasint"`
	Name  string `cbor:"1,keyasint"`
	Flags uint32 `cbor:"2,keyasint,omitempty"`
}

// TwoNamesParams: renameat and linkat {olddir, oldname, newdir, newname}.
type TwoNamesParams struct {
	OldDir  Handle `cbor:"0,keyasint"`
	OldName string `cbor:"1,keyasint"`
	NewDir  Handle `cbor:"2,keyasint"`
	NewName string `cbor:"3,keyasint"`
}

// SymlinkatParams: symlinkat{dir, name, target}; named keys, so the SFTP
// argument reversal cannot recur.
type SymlinkatParams struct {
	Dir    Handle `cbor:"0,keyasint"`
	Name   string `cbor:"1,keyasint"`
	Target string `cbor:"2,keyasint"`
}

// NameParams: readlinkat{dir, name} -> TargetResult.
type NameParams struct {
	Dir  Handle `cbor:"0,keyasint"`
	Name string `cbor:"1,keyasint"`
}

// TargetResult is a symlink's target.
type TargetResult struct {
	Target string `cbor:"0,keyasint"`
}

// StatvfsResult is the filesystem of a handle (OpenSSH's statvfs fields
// minus fsid and flag).
type StatvfsResult struct {
	Bsize   uint64 `cbor:"0,keyasint"`
	Frsize  uint64 `cbor:"1,keyasint"`
	Blocks  uint64 `cbor:"2,keyasint"`
	Bfree   uint64 `cbor:"3,keyasint"`
	Bavail  uint64 `cbor:"4,keyasint"`
	Files   uint64 `cbor:"5,keyasint"`
	Ffree   uint64 `cbor:"6,keyasint"`
	Favail  uint64 `cbor:"7,keyasint"`
	Namemax uint64 `cbor:"8,keyasint"`
}

// CopyDataParams: copy_data{src, srcoff, len, dst, dstoff} -> CountResult;
// len 0 copies to the end of src.
type CopyDataParams struct {
	Src    Handle `cbor:"0,keyasint"`
	SrcOff uint64 `cbor:"1,keyasint"`
	Len    uint64 `cbor:"2,keyasint"`
	Dst    Handle `cbor:"3,keyasint"`
	DstOff uint64 `cbor:"4,keyasint"`
}

// CountResult is a byte count.
type CountResult struct {
	N uint64 `cbor:"0,keyasint"`
}

// TreeParams: tree{dir, depth, want, ? budget} -> a stream of
// EntriesResult replies with the request's id, the last with end_of_list.
// Depth 0 means MaxTreeDepth.
type TreeParams struct {
	Dir    Handle `cbor:"0,keyasint"`
	Depth  uint32 `cbor:"1,keyasint"`
	Want   uint32 `cbor:"2,keyasint"`
	Budget uint32 `cbor:"3,keyasint,omitempty"`
}

var (
	encMode = frame.EncMode
	decMode = mustDecMode()
)

// mustDecMode is the strict decoder with this protocol's cardinalities: a
// walk list, a readdir page, a tree page.
func mustDecMode() cbor.DecMode {
	dm, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		MaxNestedLevels:   8,
		MaxMapPairs:       32,
		MaxArrayElements:  maxEntriesPerPage,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		UTF8:              cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}

// Marshal encodes a params or result struct.
func Marshal(v any) (Params, error) {
	b, err := encMode.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("filemode: encode %T: %w", v, err)
	}
	return b, nil
}

// Unmarshal decodes params or a result strictly; empty input leaves v
// zero.
func Unmarshal(p Params, v any) error {
	if len(p) == 0 {
		return nil
	}
	if err := decMode.Unmarshal(p, v); err != nil {
		return fmt.Errorf("%w: %T: %v", ErrProtocol, v, err)
	}
	return nil
}

// WriteFrame writes one length-prefixed CBOR frame.
func WriteFrame(w io.Writer, v any) error {
	body, err := encMode.Marshal(v)
	if err != nil {
		return err
	}
	if len(body) > MaxFrame {
		return ErrFrameTooLarge
	}
	buf := make([]byte, frameHeaderSize+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)))
	copy(buf[frameHeaderSize:], body)
	_, err = w.Write(buf)
	return err
}

// ReadFrame reads one length-prefixed frame into v.
func ReadFrame(r io.Reader, v any) error {
	var hdr [frameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrame {
		return ErrFrameTooLarge
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	if err := decMode.Unmarshal(body, v); err != nil {
		return fmt.Errorf("%w: %v", ErrProtocol, err)
	}
	return nil
}

// Error is a reply with a non-zero code.
type Error struct {
	Code uint32
	Msg  string
}

// Error implements error.
func (e *Error) Error() string {
	if e.Msg != "" {
		return fmt.Sprintf("filemode: %s: %s", CodeName(e.Code), e.Msg)
	}
	return "filemode: " + CodeName(e.Code)
}

// Is makes errors.Is(err, &Error{Code: c}) compare codes.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}

// codeNames spells each code for messages.
var codeNames = map[uint32]string{
	CodeOK: "ok", CodeEOF: "eof", CodeNoSuchFile: "no such file", CodePermissionDenied: "permission denied",
	CodeFailure: "failure", CodeBadMessage: "bad message", CodeOpUnsupported: "operation unsupported",
	CodeInvalidHandle: "invalid handle", CodeNoSuchPath: "no such path", CodeFileAlreadyExists: "file already exists",
	CodeWriteProtect: "write protected", CodeNoMedia: "no media", CodeNoSpace: "no space on filesystem",
	CodeQuotaExceeded: "quota exceeded", CodeUnknownPrincipal: "unknown principal", CodeLockConflict: "lock conflict",
	CodeDirNotEmpty: "directory not empty", CodeNotADirectory: "not a directory", CodeInvalidFilename: "invalid filename",
	CodeLinkLoop: "link loop", CodeCannotDelete: "cannot delete", CodeInvalidParameter: "invalid parameter",
	CodeFileIsADirectory: "is a directory", CodeByteRangeLockConflict: "byte range lock conflict",
	CodeByteRangeLockRefused: "byte range lock refused", CodeDeletePending: "delete pending", CodeFileCorrupt: "file corrupt",
	CodeOwnerInvalid: "owner invalid", CodeGroupInvalid: "group invalid", CodeNoMatchingByteRangeLock: "no matching byte range lock",
	CodeTooManyHandles: "too many handles", CodeOpDenied: "operation denied by server policy",
}

// CodeName spells an error code.
func CodeName(c uint32) string {
	if s, ok := codeNames[c]; ok {
		return s
	}
	return fmt.Sprintf("error %d", c)
}
