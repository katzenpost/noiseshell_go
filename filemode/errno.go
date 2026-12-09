package filemode

import (
	"errors"
	"io/fs"
	"syscall"
)

// codeOf maps an OS error to a protocol error code.
func codeOf(err error) uint32 {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			return codeOf(pe.Err)
		}
		return CodeFailure
	}
	switch errno {
	case syscall.ENOENT:
		return CodeNoSuchFile
	case syscall.EACCES, syscall.EPERM:
		return CodePermissionDenied
	case syscall.EEXIST:
		return CodeFileAlreadyExists
	case syscall.ENOTEMPTY:
		return CodeDirNotEmpty
	case syscall.ENOTDIR:
		return CodeNotADirectory
	case syscall.EISDIR:
		return CodeFileIsADirectory
	case syscall.ELOOP, syscall.EMLINK: // FreeBSD reports O_NOFOLLOW on a symlink as EMLINK
		return CodeLinkLoop
	case syscall.ENOSPC:
		return CodeNoSpace
	case syscall.EDQUOT:
		return CodeQuotaExceeded
	case syscall.EROFS:
		return CodeWriteProtect
	case syscall.EBADF:
		return CodeInvalidHandle
	case syscall.EINVAL:
		return CodeInvalidParameter
	case syscall.ENAMETOOLONG:
		return CodeInvalidFilename
	case syscall.ENXIO, syscall.ENODEV:
		return CodeNoMedia
	case syscall.EOPNOTSUPP, syscall.ENOSYS:
		return CodeOpUnsupported
	}
	return CodeFailure
}

// osError wraps an OS error as a reply error with its message.
func osError(err error) *Error {
	var errno syscall.Errno
	msg := err.Error()
	if errors.As(err, &errno) {
		msg = errno.Error()
	}
	return &Error{Code: codeOf(err), Msg: msg}
}

// errEscape is the reply when a symlink would lead above the root.
var errEscape = &Error{Code: CodePermissionDenied, Msg: "path escapes the permitted root"}
