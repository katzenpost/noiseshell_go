package filemode

import "time"

// Operations (the op field of a request). Writes marks the ones the
// read-only mode refuses.
const (
	OpHello      = "hello"
	OpWalk       = "walk"
	OpOpenat     = "openat"
	OpRead       = "read"
	OpWrite      = "write"
	OpClose      = "close"
	OpStat       = "stat"
	OpFstat      = "fstat"
	OpFsetstat   = "fsetstat"
	OpReaddir    = "readdir"
	OpMkdirat    = "mkdirat"
	OpUnlinkat   = "unlinkat"
	OpRenameat   = "renameat"
	OpLinkat     = "linkat"
	OpSymlinkat  = "symlinkat"
	OpReadlinkat = "readlinkat"
	OpFsync      = "fsync"
	OpStatvfs    = "statvfs"
	OpCopyData   = "copy_data"
	OpTree       = "tree"
)

// Ops lists every operation a server may advertise, in a fixed order.
var Ops = []string{OpWalk, OpOpenat, OpRead, OpWrite, OpClose, OpStat, OpFstat, OpFsetstat, OpReaddir, OpMkdirat, OpUnlinkat, OpRenameat, OpLinkat, OpSymlinkat, OpReadlinkat, OpFsync, OpStatvfs, OpCopyData, OpTree}

// Writes reports whether op mutates the tree (sftp-server's does_write):
// read-only mode refuses these, and a client cannot assume it has them.
func Writes(op string) bool {
	switch op {
	case OpWrite, OpFsetstat, OpMkdirat, OpUnlinkat, OpRenameat, OpLinkat, OpSymlinkat, OpFsync, OpCopyData:
		return true
	}
	return false
}

// Handle is a client-visible handle id. RootHandle is the permitted root
// directory, open on every connection; the client may pre-choose the id of
// any other handle (9P fid style) or let the server pick one.
type Handle = uint32

// RootHandle is the handle of the permitted root directory.
const RootHandle Handle = 0

// Access bits of openat (POSIX-ish, not NFSv4 ACE4).
const (
	AccessRead      uint32 = 1 << 0
	AccessWrite     uint32 = 1 << 1
	AccessAppend    uint32 = 1 << 2
	AccessCreate    uint32 = 1 << 3
	AccessTruncate  uint32 = 1 << 4
	AccessExcl      uint32 = 1 << 5
	AccessDirectory uint32 = 1 << 6
	AccessNoFollow  uint32 = 1 << 7
	// accessKnown is every defined bit; others are invalid_parameter.
	accessKnown = AccessRead | AccessWrite | AccessAppend | AccessCreate | AccessTruncate | AccessExcl | AccessDirectory | AccessNoFollow
	// accessWrites are the bits that make an openat a writing operation.
	accessWrites = AccessWrite | AccessAppend | AccessCreate | AccessTruncate
)

// Unlinkat flags.
const (
	// UnlinkRemoveDir removes a directory (rmdir) instead of a file.
	UnlinkRemoveDir uint32 = 1 << 0
)

// Attribute keys (the attrs map) and the matching want bits, 1 << key.
// Type is always present; every other key is present only when asked for
// and available.
const (
	AttrType  uint8 = 1
	AttrSize  uint8 = 2
	AttrAlloc uint8 = 3
	AttrOwner uint8 = 4
	AttrGroup uint8 = 5
	AttrMode  uint8 = 6
	AttrAtime uint8 = 7
	AttrMtime uint8 = 8
	AttrCtime uint8 = 9
	AttrBtime uint8 = 10
	AttrNlink uint8 = 11

	WantType  uint32 = 1 << AttrType
	WantSize  uint32 = 1 << AttrSize
	WantAlloc uint32 = 1 << AttrAlloc
	WantOwner uint32 = 1 << AttrOwner
	WantGroup uint32 = 1 << AttrGroup
	WantMode  uint32 = 1 << AttrMode
	WantAtime uint32 = 1 << AttrAtime
	WantMtime uint32 = 1 << AttrMtime
	WantCtime uint32 = 1 << AttrCtime
	WantBtime uint32 = 1 << AttrBtime
	WantNlink uint32 = 1 << AttrNlink
	// WantAll asks for every attribute.
	WantAll = WantType | WantSize | WantAlloc | WantOwner | WantGroup | WantMode | WantAtime | WantMtime | WantCtime | WantBtime | WantNlink
	// WantTransfer is what a transfer needs: type, size, mode, mtime.
	WantTransfer = WantType | WantSize | WantMode | WantMtime
)

// AttrKeys lists the attribute keys a server advertises, in order.
var AttrKeys = []uint8{AttrType, AttrSize, AttrAlloc, AttrOwner, AttrGroup, AttrMode, AttrAtime, AttrMtime, AttrCtime, AttrBtime, AttrNlink}

// File types (the type attribute), the SFTP v6 values.
const (
	TypeRegular     uint8 = 1
	TypeDirectory   uint8 = 2
	TypeSymlink     uint8 = 3
	TypeSpecial     uint8 = 4
	TypeUnknown     uint8 = 5
	TypeSocket      uint8 = 6
	TypeCharDevice  uint8 = 7
	TypeBlockDevice uint8 = 8
	TypeFIFO        uint8 = 9
)

// Error codes: the SFTP v6 list (0 to 31, with 6 and 7, which are
// client-local there, left unassigned) plus two of ours.
const (
	CodeOK                      uint32 = 0
	CodeEOF                     uint32 = 1
	CodeNoSuchFile              uint32 = 2
	CodePermissionDenied        uint32 = 3
	CodeFailure                 uint32 = 4
	CodeBadMessage              uint32 = 5
	CodeOpUnsupported           uint32 = 8
	CodeInvalidHandle           uint32 = 9
	CodeNoSuchPath              uint32 = 10
	CodeFileAlreadyExists       uint32 = 11
	CodeWriteProtect            uint32 = 12
	CodeNoMedia                 uint32 = 13
	CodeNoSpace                 uint32 = 14
	CodeQuotaExceeded           uint32 = 15
	CodeUnknownPrincipal        uint32 = 16
	CodeLockConflict            uint32 = 17
	CodeDirNotEmpty             uint32 = 18
	CodeNotADirectory           uint32 = 19
	CodeInvalidFilename         uint32 = 20
	CodeLinkLoop                uint32 = 21
	CodeCannotDelete            uint32 = 22
	CodeInvalidParameter        uint32 = 23
	CodeFileIsADirectory        uint32 = 24
	CodeByteRangeLockConflict   uint32 = 25
	CodeByteRangeLockRefused    uint32 = 26
	CodeDeletePending           uint32 = 27
	CodeFileCorrupt             uint32 = 28
	CodeOwnerInvalid            uint32 = 29
	CodeGroupInvalid            uint32 = 30
	CodeNoMatchingByteRangeLock uint32 = 31
	// CodeTooManyHandles: the server's handle table is full.
	CodeTooManyHandles uint32 = 32
	// CodeOpDenied: the operation is on the server's deny list, off its
	// allow list, or writes in read-only mode.
	CodeOpDenied uint32 = 33
)

// Protocol limits. The server advertises its own in hello; these are the
// defaults and the hard caps.
const (
	// Version is the protocol version in hello.
	Version = 1
	// DefaultMaxRead and DefaultMaxWrite are the largest data lengths a
	// server completes in one read or write (OpenSSH's 256 KiB message
	// cap, minus room for the frame).
	DefaultMaxRead  = 256 * 1024
	DefaultMaxWrite = 256 * 1024
	// DefaultMaxHandles bounds open handles per channel.
	DefaultMaxHandles = 1024
	// MaxWalk is the most components one walk may name (9P's sixteen).
	MaxWalk = 16
	// MaxNameLen is the longest component accepted (NAME_MAX).
	MaxNameLen = 255
	// MaxTargetLen bounds a symlink target (PATH_MAX).
	MaxTargetLen = 4096
	// MaxTreeDepth caps a tree request's depth; depth 0 means this.
	MaxTreeDepth = 64
	// DefaultPageBudget is the readdir and tree page size in encoded
	// bytes when the request names none; MaxPageBudget caps a request.
	DefaultPageBudget = 64 * 1024
	MaxPageBudget     = 1024 * 1024
	// readdirBatch is how many entries the server reads from the OS at a
	// time while filling a page.
	readdirBatch = 128
	// frameOverhead is the room beyond max_read or max_write allowed for a
	// frame's maps, integers and strings.
	frameOverhead = 4096
	// MaxFrame is the largest encoded request or reply the codec accepts.
	MaxFrame = DefaultMaxWrite + frameOverhead
	// frameHeaderSize is the u32be length prefix.
	frameHeaderSize = 4
	// maxEntriesPerPage bounds the entries array of one page on decode.
	maxEntriesPerPage = 65536
	// copyChunk is the fallback copy_data buffer when copy_file_range is
	// unavailable.
	copyChunk = 1024 * 1024
	// MaxCopy bounds one copy_data request; 0 in the request means to EOF
	// and is capped here too.
	MaxCopy = 1 << 40

	// DefaultCreateMode is the mode of a file created by openat without
	// one, DefaultMkdirMode that of mkdirat, both before the umask.
	DefaultCreateMode = 0o666
	DefaultMkdirMode  = 0o777
)

// Client transfer policy (research/06: sftp's 64 outstanding requests).
const (
	// Outstanding is the number of requests a transfer keeps in flight.
	Outstanding = 64
	// ChunkSize is the read or write size per request, capped by the
	// server's advertised limit.
	ChunkSize = 64 * 1024
	// TreeConcurrency is how many files a tree transfer works on at once;
	// Outstanding bounds the requests across them.
	TreeConcurrency = 16
	// PartSuffix is appended to a transfer's temporary name, which is
	// renamed over the target when the data is complete.
	PartSuffix = ".noisesh-part"
	// PartFileMode is a download's mode until it is complete: the remote
	// mode is applied only then, so a private file is never readable by
	// others half-written.
	PartFileMode = 0o600
	// ProgressInterval is how often a transfer reports progress.
	ProgressInterval = 500 * time.Millisecond
)

// Config keys of the [file] table and their defaults.
const (
	// RootHome is the root value meaning the account's home directory.
	RootHome = "~"
	// RootHomePrefix starts a root relative to the home directory.
	RootHomePrefix = "~/"
)

// Wire keys of the request and reply envelopes.
const (
	keyID     = 0
	keyOp     = 1
	keyParams = 2
	keyCode   = 1
	keyMsg    = 2
	keyResult = 3
	// helloID is the id of the server's unsolicited hello reply.
	helloID uint32 = 0
)
