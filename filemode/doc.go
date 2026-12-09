// Package filemode is noisesh's file transfer protocol, a CBOR
// request/reply protocol on a "file" channel (PLAN section 3.4, D2: not
// SFTP). Its model is 9P's rather than SFTP's: the server holds a
// directory descriptor for the permitted root and every operation names a
// directory handle plus one path component (a short component list for
// walk), never a path string; a "/" inside a name, and the names "." and
// "..", are protocol errors. The server resolves relative to the handle
// with openat2(RESOLVE_BENEATH) on Linux, O_RESOLVE_BENEATH on FreeBSD and
// openat with O_NOFOLLOW elsewhere, so no operation can reach above the
// root. There is no realpath and no "~" expansion, and the daemon never
// interprets a path string.
//
// From SFTP it keeps: a request id on every frame with replies in any
// order, explicit 64-bit offsets on read and write (no server file
// position), opaque handles the client may pre-choose so open and read
// travel in one batch, limits advertised in the hello frame, v6-style
// attributes as a CBOR map with absent keys meaning "not provided", the
// v6 error codes, copy_data, fsync, statvfs, POSIX rename semantics,
// end_of_list on directory pages, and per-operation allow and deny lists
// with a read-only mode keyed by each operation's writes flag. From 9P2000.L
// it takes the *at family as the mutators; from rsync the file-list-first
// idea as the tree operation. The wire format is in docs/spec section 6.
//
// Server serves one channel; Client drives one. Get, Put, GetTree and
// PutTree are the pipelined transfers the noisesh file subcommand uses.
package filemode
