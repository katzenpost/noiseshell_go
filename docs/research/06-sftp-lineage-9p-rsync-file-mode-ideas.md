# SFTP lineage mined for noisesh "file mode"

Sources fetched (all succeeded unless noted): draft-ietf-secsh-filexfer-02 (v3) https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-02 ; draft-ietf-secsh-filexfer-13 (v6) https://www.ietf.org/archive/id/draft-ietf-secsh-filexfer-13.txt (the datatracker HTML render truncates; the .txt archive was needed for §8.8–8.9, §9.4) ; extensions draft https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-extensions-00 ; OpenSSH PROTOCOL https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL ; sftp-server.c, sftp-client.c, sftp-common.h (same repo) ; sftp-server(8) https://man.openbsd.org/sftp-server.8 ; sftp(1) https://man.openbsd.org/sftp.1 ; sshd_config(5) https://man.openbsd.org/sshd_config.5 ; Plan 9 intro(5) https://9p.io/magic/man2html/5/intro and walk(5) https://9p.io/magic/man2html/5/walk ; 9P2000.L https://github.com/chaos/diod/blob/master/protocol.md ; rsync https://rsync.samba.org/how-rsync-works.html ; Stenberg "Making SFTP transfers fast" https://daniel.haxx.se/blog/2010/12/08/making-sftp-transfers-fast/ ; rclone sftp docs https://rclone.org/sftp/ . One partial failure: the rclone forum thread on millions of small files (https://forum.rclone.org/t/rclone-serve-vs-plain-sftp-for-millions-of-small-files/54175) contains only "The overhead for millions of small files can be enormous" and no analysis; I did not find a rigorous small-files benchmark, only the libssh2 latency write-up.

## 1. SFTP v3 (what OpenSSH implements) vs v6 (what the drafts fixed)

**v3 wire basics** (filexfer-02): packet = `uint32 length, byte type, byte[length-1] data`; `uint32 id` is the first payload field of every request/response, used to match replies. Request types: INIT 1, OPEN 3, CLOSE 4, READ 5, WRITE 6, LSTAT 7, FSTAT 8, SETSTAT 9, FSETSTAT 10, OPENDIR 11, READDIR 12, REMOVE 13, MKDIR 14, RMDIR 15, REALPATH 16, STAT 17, RENAME 18, READLINK 19, SYMLINK 20, EXTENDED 200; replies VERSION 2, STATUS 101, HANDLE 102, DATA 103, NAME 104, ATTRS 105, EXTENDED_REPLY 201. Handles are opaque server-chosen strings, "MUST NOT be longer than 256 bytes". Servers "SHOULD support packets of at least 34000 bytes" (so 32768-byte reads/writes). OpenSSH caps at `SFTP_MAX_MSG_LENGTH (256 * 1024)` (sftp-common.h).

v3 ATTRS:
```
uint32 flags
uint64 size          if SSH_FILEXFER_ATTR_SIZE        0x01
uint32 uid, gid      if SSH_FILEXFER_ATTR_UIDGID      0x02
uint32 permissions   if SSH_FILEXFER_ATTR_PERMISSIONS 0x04
uint32 atime, mtime  if SSH_FILEXFER_ATTR_ACMODTIME   0x08   (32-bit seconds, no ctime, no ns)
uint32 extended_count + (string type, string data)*  if 0x80000000
```
v3 READ: `string handle, uint64 offset, uint32 len`. v3 NAME: `uint32 count, (string filename, string longname, ATTRS)*` where longname is an unspecified ls-style line "clients should not parse". End of READDIR = STATUS with SSH_FX_EOF. v3 has nine status codes: OK 0, EOF 1, NO_SUCH_FILE 2, PERMISSION_DENIED 3, FAILURE 4, BAD_MESSAGE 5, NO_CONNECTION 6, CONNECTION_LOST 7, OP_UNSUPPORTED 8 (6 and 7 are client-local pseudo-codes). SYMLINK is `string linkpath, string targetpath` in the draft; OpenSSH "inadvertently reversed" it and kept the reversal because "fixing this ... would cause incompatibility" (PROTOCOL §4.1).

**v6 fixes** (filexfer-13):

- *Request matching*: "the server is allowed to send responses to them in a different order" and "There is no limit on the number of outstanding (non-acknowledged) requests".
- *Attributes* — the big win:
```
uint32 valid-attribute-flags
byte   type           always   (REGULAR 1 DIRECTORY 2 SYMLINK 3 SPECIAL 4 UNKNOWN 5 SOCKET 6 CHAR_DEVICE 7 BLOCK_DEVICE 8 FIFO 9)
uint64 size                         SIZE             0x0001
uint64 allocation-size              ALLOCATION_SIZE  0x0400
string owner, string group          OWNERGROUP       0x0080   ("user@dns_domain" form; 0x0002 uid/gid "MUST NOT appear")
uint32 permissions                  PERMISSIONS      0x0004
int64 atime + uint32 atime-nseconds ACCESSTIME 0x0008 / SUBSECOND_TIMES 0x0100
int64 createtime + nseconds         CREATETIME       0x0010
int64 mtime + nseconds              MODIFYTIME       0x0020
int64 ctime + nseconds              CTIME            0x8000
string acl                          ACL              0x0040   (uint32 acl-flags, uint32 ace-count, ACE{uint32 type, flag, mask; string who}*)
uint32 attrib-bits, attrib-bits-valid  BITS          0x0200   (READONLY 0x1 SYSTEM 0x2 HIDDEN 0x4 CASE_INSENSITIVE 0x8 ARCHIVE 0x10 ENCRYPTED 0x20 COMPRESSED 0x40 SPARSE 0x80 APPEND_ONLY 0x100 IMMUTABLE 0x200 SYNC 0x400 TRANSLATION_ERR 0x800)
byte   text-hint                    TEXT_HINT        0x0800   (KNOWN_TEXT 0 GUESSED_TEXT 1 KNOWN_BINARY 2 GUESSED_BINARY 3)
string mime-type                    MIME_TYPE        0x1000
uint32 link-count                   LINK_COUNT       0x2000
string untranslated-name            UNTRANSLATED_NAME 0x4000 (only with TRANSLATION_ERR bit)
extension-pairs                     EXTENDED         0x80000000
```
"Values greater than 999,999,999 for nseconds are considered invalid."
- *Error codes* (0–31): v3's 0–8 plus INVALID_HANDLE 9, NO_SUCH_PATH 10, FILE_ALREADY_EXISTS 11, WRITE_PROTECT 12, NO_MEDIA 13, NO_SPACE_ON_FILESYSTEM 14, QUOTA_EXCEEDED 15, UNKNOWN_PRINCIPAL 16, LOCK_CONFLICT 17, DIR_NOT_EMPTY 18, NOT_A_DIRECTORY 19, INVALID_FILENAME 20, LINK_LOOP 21, CANNOT_DELETE 22, INVALID_PARAMETER 23, FILE_IS_A_DIRECTORY 24, BYTE_RANGE_LOCK_CONFLICT 25, BYTE_RANGE_LOCK_REFUSED 26, DELETE_PENDING 27, FILE_CORRUPT 28, OWNER_INVALID 29, GROUP_INVALID 30, NO_MATCHING_BYTE_RANGE_LOCK 31. STATUS carries `uint32 code, string message[UTF-8], string language-tag, error-specific data` (only UNKNOWN_PRINCIPAL defines extra data: `string unknown-name*`).
- *OPEN*: `string filename, uint32 desired-access, uint32 flags, ATTRS`. desired-access uses NFSv4 ACE4 bits (READ_DATA 0x1, WRITE_DATA 0x2, APPEND_DATA 0x4, READ_NAMED_ATTRS 0x8, WRITE_NAMED_ATTRS 0x10, EXECUTE 0x20, DELETE_CHILD 0x40, READ_ATTRIBUTES 0x80, WRITE_ATTRIBUTES 0x100, DELETE 0x10000, READ_ACL 0x20000, WRITE_ACL 0x40000, WRITE_OWNER 0x80000, SYNCHRONIZE 0x100000). flags: disposition mask 0x7 = CREATE_NEW 0 / CREATE_TRUNCATE 1 / OPEN_EXISTING 2 / OPEN_OR_CREATE 3 / TRUNCATE_EXISTING 4; APPEND_DATA 0x8; APPEND_DATA_ATOMIC 0x10 ("Data MUST be written atomically"); TEXT_MODE 0x20; BLOCK_READ 0x40 / BLOCK_WRITE 0x80 / BLOCK_DELETE 0x100 / BLOCK_ADVISORY 0x200 (sharing modes); NOFOLLOW 0x400 ("open MUST fail ... SSH_FX_LINK_LOOP"); DELETE_ON_CLOSE 0x800; ACCESS_AUDIT_ALARM_INFO 0x1000; ACCESS_BACKUP 0x2000; BACKUP_STREAM 0x4000; OVERRIDE_OWNER 0x8000.
- *RENAME*: `oldpath, newpath, uint32 flags` with OVERWRITE 0x1 (else FILE_ALREADY_EXISTS), ATOMIC 0x2 ("replaced in an atomic fashion"), NATIVE 0x4 ("free to do the rename operation in whatever fashion").
- *LINK*: `string new-link-path, string existing-path, bool sym-link` — one op, explicit order, servers "may return SSH_FX_OP_UNSUPPORTED for either".
- *BLOCK/UNBLOCK*: `string handle, uint64 offset, uint64 length, uint32 uLockMask`; length 0 = "to the current end-of-file". UNBLOCK omits the mask.
- *Text mode*: `newline` extension in VERSION: `string "newline", string new-canonical-separator`, "All clients MUST support this extension"; canonical form is CRLF; in TEXT_MODE "the offset field in the read and write functions is ignored" (a `text-seek` extension is only an IANA name).
- *Filenames*: "The preferred encoding for filenames is UTF-8", shortest encoding MUST be used, server normalizes; a `filename-charset` extension exists only when the server cannot guarantee UTF-8. `..` is "SHOULD interpret ... as parent directory" — i.e. the server parses path strings.
- *version-select*: `string "version-select", string version-from-list`, "MUST be the first request"; on rejection the server "MUST then close the channel".
- *supported2* (server MUST send in VERSION):
```
uint32 supported-attribute-mask, supported-attribute-bits, supported-open-flags, supported-access-mask
uint32 max-read-size                 ("the maximum read size that the server guarantees to complete")
uint16 supported-open-block-vector, supported-block-vector  (bit 0 = no-locking always set)
uint32 attrib-extension-count; string attrib-extension-names[]
uint32 extension-count; string extension-names[]
```
- *READDIR / end-of-list*: NAME becomes `uint32 count, (string filename, ATTRS)*, bool end-of-list [optional]` — longname is gone; "If this field is present and true, there are no more entries", saving the extra EOF round trip. §8.2.2 still allows STATUS/EOF.
- *REALPATH*: `string original-path, byte control-byte [optional], string compose-path[0..n]`; control = NO_CHECK 1 (default; "MUST NOT fail", dummy attrs, no symlink resolution), STAT_IF 2 (attrs if exists, else type UNKNOWN), STAT_ALWAYS 3 (fail if missing). "The server MUST take the 'original-path' and apply the 'compose-path' as a modification to it" element by element.

## 2. OpenSSH extensions and deployment knobs

OpenSSH stays at v3: "Newer versions of the draft will not be supported, though some features are individually implemented as extensions". Extensions are advertised in VERSION as `string name, string version` pairs; "Clients MUST check the version number". Exact layouts (PROTOCOL §4.3–4.12), all as `uint32 id, string "<name>", ...`:

```
posix-rename@openssh.com   string oldpath, string newpath   -> rename(2) semantics, STATUS
statvfs@openssh.com        string path    ; fstatvfs@openssh.com  string handle
  reply: uint64 f_bsize f_frsize f_blocks f_bfree f_bavail f_files f_ffree f_favail f_fsid f_flag f_namemax
         f_flag: SSH_FXE_STATVFS_ST_RDONLY 0x1, ST_NOSUID 0x2
hardlink@openssh.com       string oldpath, string newpath   -> link(2)
fsync@openssh.com          string handle                    -> fsync(fd)
lsetstat@openssh.com       string path, ATTRS attrs         (setstat on symlinks)
limits@openssh.com         (no args)
  reply: uint64 max-packet-length, max-read-length, max-write-length, max-open-handles
         "Servers SHOULD set [max-packet-length] at least to 34000"; 0 = "server relies on the OS to enforce limits"
expand-path@openssh.com    string path                      (~, ~user, relative; reply like REALPATH)
copy-data                  string read-from-handle, uint64 read-from-offset, uint64 read-data-length,
                           string write-to-handle, uint64 write-to-offset
                           length 0 = until EOF; same handle -> SSH_FX_INVALID_PARAMETER (OpenSSH); the extensions draft
                           instead says servers SHOULD allow same handle but MUST fail overlapping ranges
home-directory             string username   ("" = current user)
users-groups-by-id@openssh.com  string uids, string gids (packed uint32s) -> reply string usernames, string groupnames
                           ("" where a name cannot be identified)
```
No `getusergroup` exists; `users-groups-by-id` is the thing. The extensions draft also has `check-file-handle`/`check-file-name` (`string hash-algorithm-list, uint64 start-offset, uint64 length, uint32 block-size`; "An independent hash MUST be computed over every block"), `space-available`, `copy-file` (path-based, `bool overwrite-destination`), `vendor-id`, `get-temp-folder`/`make-temp-folder`.

sftp-server(8): `-p allowed_requests` ("All request types that are not on the allowed list will be logged and replied to with a failure message"; "Care must be taken ... requests made implicitly by SFTP clients"), `-P denied_requests` (denied list applied first), `-Q requests` lists names, `-R` read-only (`request_permitted(): if (readonly && h->does_write)` plus `process_open` refusing O_CREAT/O_TRUNC/non-read opens), `-d start_directory` (`%d`, `%u` tokens; implemented as a plain `chdir(homedir)` that logs and continues on failure), `-u umask` (octal, 0–0777). Handler table: open close read write lstat fstat setstat fsetstat opendir readdir remove mkdir rmdir realpath stat rename readlink symlink; extended handlers flagged does_write: posix-rename, hardlink, fsync, lsetstat, copy-data (1); statvfs, fstatvfs, limits, expand-path, home-directory, users-groups-by-id (0). Handles are `put_u32(index)` into a fixed array. READDIR sends up to 100 entries per NAME (`if (count == 100) break;` with `/* XXX check packet size instead */`).

Chroot pattern: `ChrootDirectory` + `ForceCommand internal-sftp` ("requires no support files"); pain: "sshd(8) checks that all components of the pathname are root-owned directories which are not writable by group or others", and "sessions which use logging may require /dev/log inside the chroot directory" / "requires that syslogd(8) establish a logging socket" (sshd_config(5), sftp-server(8)). Your dirfd-root design removes both: no root-owned ancestor requirement, logging stays in the parent process.

## 3. Client behaviour: fast vs slow

- sftp(1): `-B buffer_size` "The default is 32768 bytes"; `-R num_requests` "The default is 64 outstanding requests"; `-a`/`reget`/`reput` resume; `-f` fsync only "if the server implements the fsync@openssh.com extension".
- sftp-client.c download: `sftp_stat()` for size/mode (rejects non-regular), `send_open(... SSH2_FXF_READ)`, then a TAILQ of up to `num_requests` outstanding READs each with an explicit uint64 offset and `download_buflen`; replies matched by id via `request_find()` so they may arrive out of order; short reads trigger "Resend the request for the missing data" at the correct offset; STATUS ends the loop (error unless EOF). Resume: `fstat` local file, `offset = highwater = st.st_size`, abort if local larger. `sftp_init` queries `limits@openssh.com` and sets buflen = `MIN(limits.read_length, SFTP_MAX_MSG_LENGTH - 1024)`; `max-open-handles` is parsed but unused. `sftp_lsreaddir` loops READDIR until EOF or count 0, discarding names containing a separator.
- Why explicit offsets matter: because every READ/WRITE names `(handle, offset, len)` and the server keeps no file position, N requests can be in flight and complete in any order, and resumption is just "start at local size". Stenberg: each packet "gets its own server acknowledgment", "A single SFTP packet cannot be larger than 32768 bytes", fix is "send out several packets before we expect the answers to previous ones", giving an 8x upload gain on a high-latency link. rclone: `--sftp-concurrency` 64 "outstanding requests for one file ... will increase throughput on high latency links"; `--sftp-chunk-size` "The RFC limits this to 32768 bytes" but servers are "typically limited to a maximum total package size of 256k"; raising it "will increase transfer speed dramatically on high latency links".
- The structural small-files problem: per file the client needs OPEN → (STAT or FSTAT) → READ(s) → CLOSE = 3–4 serial RTTs minimum plus a READDIR per 100 entries per directory; there is no "fetch tree" op and `realpath` adds another RTT at session start. Pipelining within one file does not help a million 2 KB files; only cross-file pipelining or a tree op does.

## 4. Two comparators

**9P / 9P2000.L.** intro(5): "Each T-message has a tag field, chosen and used by the client"; "Fids are chosen by the client"; "The fid supplied in an attach message will be taken by the server to refer to the root of the served file tree"; "Walk returns a new fid that refers to the resulting file"; "I/O of a given number of bytes at a given offset on an open file is done by read and write"; "A client should clunk any fid that is no longer needed". walk(5): `Twalk fid newfid nwname nwname*(wname)` → `Rwalk nwqid*(qid)`, "a maximum of sixteen name elements", partial success returns the qids walked and leaves newfid unaffected, "The fid must represent a directory unless zero path name elements", and "A walk of the name '..' in the root directory of a server is equivalent to a walk with no name elements" — the capability semantics you want, baked into the protocol. 9P2000.L adds `Tlopen` (Linux open flags), `Tgetattr request_mask` → `valid` mask, `Treaddir fid offset count` → `(qid offset type name)*`, `Tfsync`, `Tlock/Tgetlock`, `Tlink dfid fid name`, `Trenameat olddirfid oldname newdirfid newname`, `Tunlinkat dirfd name flags`, `Tstatfs`, and `Rlerror ecode` = Linux errno. These are the `*at()` syscalls on the wire — exactly what an openat/RESOLVE_BENEATH server wants.

**rsync.** "The file list includes not only the pathnames but also ownership, mode, permissions, size and modtime"; entries are streamed as built, sorted, then referenced by index. "The output of the generator is input for the sender and the output of the sender is input for the receiver" — three stages running concurrently, so no per-file RTT. Deltas: generator sends block checksums of the basis file, sender uses a rolling checksum to find matches and sends `(offset,len)` references or literal bytes; receiver writes a temp file and "It is then renamed to replace the basis file". The downside is also documented: the protocol is "an unbroken stream of bytes", context-dependent and "hard to document, debug, or extend". Steal the shape (metadata-list-first, index-addressed files, temp-then-rename), not the encoding.

## 5. Analysis

### (A) STEAL (near-verbatim)
- **Request id + out-of-order replies**: v6 §4 explicitly permits reordering with unbounded outstanding requests; sftp-client's TAILQ shows the client side. `{id, op, ...}` on every frame; replies carry the same id.
- **Explicit `uint64 offset` on every read/write, no server file position**: enables 64-deep pipelining, out-of-order completion, trivial resume (`reget`), parallel readers of one handle.
- **Opaque server-chosen handles with a size cap** (≤256 bytes in v3/v6; OpenSSH uses a 4-byte index). Use small CBOR byte strings or ints; validate every handle (`handle_from_string` checks in-use).
- **Limits advertised at session open**: `limits@openssh.com`'s four uint64s (max-packet, max-read, max-write, max-open-handles, 0 = unlimited) plus v6 supported2's `max-read-size` guarantee ("the server guarantees to complete"). Put them in the hello frame so no extra RTT.
- **v6 attribute richness**: type byte always present; int64 seconds + uint32 ns for atime/mtime/ctime/crtime; owner/group as strings; allocation-size; link-count; attrib-bits with a `valid` mask. CBOR sketch: `attrs = {1:type, 2:size, 3:alloc, 4:owner, 5:group, 6:mode, 7:[sec,ns] atime, 8:mtime, 9:ctime, 10:btime, 11:nlink, 12:bits, 13:bits_valid}` with absent keys = not provided, replacing the flags word.
- **v6 error codes** (9–31): NO_SUCH_PATH vs NO_SUCH_FILE, FILE_ALREADY_EXISTS, DIR_NOT_EMPTY, NOT_A_DIRECTORY, FILE_IS_A_DIRECTORY, LINK_LOOP, NO_SPACE, QUOTA_EXCEEDED, INVALID_HANDLE, INVALID_PARAMETER, LOCK_CONFLICT. Or go 9P2000.L and send an errno-like numeric code plus optional UTF-8 message; either way far more than nine.
- **`copy-data`** `(src_handle, src_off, len, dst_handle, dst_off)`, len 0 = to EOF: server-side copy/clone (copy_file_range) without crossing a multi-second link.
- **`fsync(handle)`**, **`statvfs(handle)`**, **`posix-rename` semantics** (rename(2): atomic replace) as the default rename, with v6's OVERWRITE/ATOMIC/NATIVE flags if you want the non-POSIX behaviour selectable.
- **`end-of-list` boolean on readdir replies** (v6 §9.4) so a listing never needs a trailing EOF round trip.
- **Request allow/deny lists and read-only mode** keyed by a `does_write` bit per operation (sftp-server's `-p/-P/-R` model), and `-u umask`.
- **UTF-8 filenames, shortest encoding**, server normalizes; filenames containing a separator rejected in listings (sftp_lsreaddir does this on the client; do it on both sides).
- **`users-groups-by-id`-style batch resolution** if you ever send numeric ids; better, send names as v6 does and skip it.

### (B) ADAPT
- **9P walk from the root dirfd replaces absolute paths + REALPATH + expand-path**. Every op takes a directory handle plus a *single component or component list*, never a string with `/`: `walk {id, op:WALK, dir:h, names:["src","main.go"]}` → `{id, handle:h2, qids:[...]}` with partial-success semantics (walk(5)). Server does `openat(dirfd, name, O_RDONLY|O_DIRECTORY|O_NOFOLLOW)` per element or `openat2(RESOLVE_BENEATH)` on the joined relative path. Keep the 16-element cap or make it a `limits` field. `..` at root = no-op, as in 9P.
- **`*at` mutators from 9P2000.L**: `renameat(olddir,oldname,newdir,newname)`, `unlinkat(dir,name,flags)`, `linkat(dir,name,srchandle)`, `symlinkat(dir,name,target)` (explicit field names kill the OpenSSH reversal bug), `mkdirat`, `openat(dir,name,access,flags,attrs)` with v6's disposition/APPEND/NOFOLLOW flags. Give `openat` an explicit `access` field but use POSIX-ish bits (read/write/append/directory), not NFSv4 ACE4 masks.
- **readdir-with-attrs, large pages**: v6 NAME already carries full ATTRS per entry; add a `want` attribute mask (9P2000.L `request_mask`) so the server can do `fstatat` only for requested fields, and page by byte budget (the limits frame) rather than OpenSSH's hard 100 entries. Return `{id, entries:[{name, attrs}...], eol:true}`.
- **Batching several requests per Noise record**: SFTP's "no limit on outstanding requests" plus CBOR sequences means a client can pack `walk+openat+read*8` into one record; define that a record may carry a CBOR array of frames and that a reply may carry an array. Allow a request to reference the *handle produced by an earlier request in the same batch* (9P's client-chosen fid gives this for free: let the client choose handle ids so `openat` and the following `read` can be sent in one record without waiting).
- **Whole-tree op for high RTT** (rsync's file-list-first idea): `tree {dir:h, depth, want_attrs, filter}` streaming `{path_components, attrs}` entries with `eol`; and a `get_tree`/`put_tree` that interleaves `{index, offset, data}` chunks referencing the list index, with temp-then-rename on the receiver. Do not reimplement rsync deltas; optionally a `check(handle, algo, off, len, block)` block-hash op (extensions draft `check-file`) for resume verification.
- **Short-read semantics**: adopt v6's "if length ≤ max-read-size the server guarantees to complete" so clients need not handle partial reads below the advertised limit — removes the "Resend the request for the missing data" dance over a 3 s RTT.
- **Resume**: keep `reget`-style offset start, but add a cheap `(size, mtime, hash-of-tail)` check instead of sftp's blind trust in local size.
- **Byte-range locks**: v6 BLOCK/UNBLOCK and 9P2000.L Tlock exist; probably advertise-but-optional via the capability list, not core.
- **statvfs**: keep but return a map, drop `f_fsid`/`f_flag` unless needed.

### (C) AVOID
- **Server-interpreted path strings** (`/`, `..`, realpath, expand-path, tilde): the entire v3/v6 model; your dirfd+component design should make a `/` inside a name a protocol error.
- **`longname` ls-style text** in NAME (v3): unspecified format, wasted bytes, "clients should not parse it". v6 already deleted it.
- **32-bit times, seconds only, no ctime/birthtime** (v3 ACMODTIME); **uid/gid as uint32** (v3 UIDGID, which v6 says "MUST NOT appear") — meaningless across hosts; send names (and optionally ids in a side map).
- **Reversed SYMLINK argument order**: avoid positional `(a,b)` pairs for anything with two paths; use named CBOR keys (`dir`,`name`,`target`).
- **Text mode / newline negotiation** (v6 TEXT_MODE, `newline`, `text-seek`): makes offsets meaningless and reads sequential, defeating pipelining. Transfer bytes; let tools convert.
- **ACE4 desired-access masks and NTFS-ish sharing modes** (BLOCK_READ/WRITE/DELETE, ACCESS_BACKUP, BACKUP_STREAM, ACLs as mandatory attrs): Windows-shaped, unimplementable on POSIX servers, OpenSSH never adopted them.
- **Per-entry STAT round trips and per-file OPEN/STAT/READ/CLOSE serialization** with no tree op — the root of the small-files slowness.
- **Separate EOF round trip to end a listing**; 100-entry hard page size with "XXX check packet size instead".
- **Nine error codes with everything mapped to FAILURE 4**; also NO_CONNECTION/CONNECTION_LOST as wire codes (they are client-local).
- **A 32 KiB/34000-byte floor baked into the spec** with silent implementation-defined ceilings (256 KiB in OpenSSH): advertise real limits in the hello and make the record size a negotiated fact, not folklore.
- **Version-select as a separate first request** and `supported2`'s separate attribute/open-flag masks: fold all capability advertisement into one hello map (`{proto:1, max_read:…, max_write:…, max_handles:…, ops:[…], attrs:[…]}`).
- **Chroot as the sandbox** (root-owned ancestors, /dev/log inside): replaced by the directory fd plus RESOLVE_BENEATH/Capsicum, which is why the walk model matters more than any individual op.
