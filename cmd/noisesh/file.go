package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/filemode"
	"github.com/katzenpost/noiseshell_go/master"
	"github.com/katzenpost/noiseshell_go/sshcompat"
)

// File subcommand verbs and their flags.
const (
	fileCmdName   = "file"
	verbLs        = "ls"
	verbGet       = "get"
	verbPut       = "put"
	verbRm        = "rm"
	verbMkdir     = "mkdir"
	verbStat      = "stat"
	flagRecursive = "-r"
	// pathSeparator splits host:path in a destination.
	pathSeparator = ":"
	// localDefault is where get writes when no local path is given.
	localDefault = "."

	fileUse   = "file <ls|get|put|rm|mkdir|stat> [-r] [-q] [-v] [-p port] [-i identity] [-l login] [-o option] [-F configfile] [user@]host[:path] [path ...]"
	fileShort = "transfer and manage files on the remote (file mode)"
	fileLong  = `noisesh file speaks the file protocol (docs/spec section 6) on a file
channel of a connection, through a running connection master when one holds
the connection and through noisesh-agent for the identity, like exec does.
Remote paths are relative to the server's file root (its [file] root,
the account's home by default); absolute paths and ".." are refused.

  ls    [user@]host[:dir]          list a directory (type, mode, size, mtime, name)
  get   [user@]host:path [local]   copy a file here; -r copies a directory tree
  put   local [user@]host[:path]   copy a file there; -r copies a directory tree
  rm    [user@]host:path           remove a file; -r removes a directory tree
  mkdir [user@]host:dir            create a directory
  stat  [user@]host:path           print attributes

Transfers write <name>.noisesh-part and rename it into place, resume a part
whose mtime matches the source, skip a target with the source's size and
mtime, and report progress on stderr unless -q. A host literally named
"file" must be written with a user@ prefix or a :port suffix, since "noisesh
file" is this subcommand.`
)

var (
	errFileUsage   = errors.New("usage: noisesh " + fileUse)
	errFileNoPath  = errors.New("a remote path is required (host:path)")
	errFileIsDir   = errors.New("is a directory; use -r")
	errFileUnknown = errors.New("unknown file verb")
)

// newFileCommand is the cobra command for help and completions; run
// dispatches to fileMain itself so that a destination named "file" with a
// user@ prefix or port still reaches the shell path.
func newFileCommand(stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	c := &cobra.Command{Use: fileUse, Short: fileShort, Long: fileLong, DisableFlagParsing: true, Args: cobra.ArbitraryArgs}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
			return cmd.Help()
		}
		code, err := fileMain(args, stdin, stdout, stderr)
		if err != nil {
			return err
		}
		if code != 0 {
			return fmt.Errorf("exit %d", code)
		}
		return nil
	}
	for _, v := range []string{verbLs, verbGet, verbPut, verbRm, verbMkdir, verbStat} {
		v := v
		sub := &cobra.Command{Use: v, Short: fileShort + ": " + v, DisableFlagParsing: true, Args: cobra.ArbitraryArgs}
		sub.RunE = func(cmd *cobra.Command, args []string) error { return c.RunE(cmd, append([]string{v}, args...)) }
		c.AddCommand(sub)
	}
	return c
}

// fileInvocation is a parsed file command line.
type fileInvocation struct {
	verb      string
	recursive bool
	inv       *sshcompat.Invocation // connection flags and the destination
	remote    []string              // components of the remote path
	local     string                // local path for get and put
}

// parseFile splits "verb [flags] positionals": flags are the ssh subset
// plus -r; the destination is the first positional for every verb but put,
// where it is the last.
func parseFile(args []string) (*fileInvocation, error) {
	if len(args) == 0 {
		return nil, errFileUsage
	}
	fi := &fileInvocation{verb: args[0]}
	switch fi.verb {
	case verbLs, verbGet, verbPut, verbRm, verbMkdir, verbStat:
	default:
		return nil, fmt.Errorf("%w %q", errFileUnknown, fi.verb)
	}
	var flags, positional []string
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == flagRecursive:
			fi.recursive = true
		case a == "--":
			positional = append(positional, rest[i+1:]...)
			i = len(rest)
		case len(a) > 1 && a[0] == '-':
			flags = append(flags, a)
			// A flag letter that takes a value, given detached, consumes
			// the next argument.
			if len(a) == 2 && strings.IndexByte(sshcompat.OptWithArg, a[1]) >= 0 && i+1 < len(rest) {
				flags = append(flags, rest[i+1])
				i++
			}
		default:
			positional = append(positional, a)
		}
	}
	var dest string
	switch fi.verb {
	case verbPut:
		if len(positional) != 2 {
			return nil, errFileUsage
		}
		fi.local, dest = positional[0], positional[1]
	case verbGet:
		if len(positional) < 1 || len(positional) > 2 {
			return nil, errFileUsage
		}
		dest, fi.local = positional[0], localDefault
		if len(positional) == 2 {
			fi.local = positional[1]
		}
	default:
		if len(positional) != 1 {
			return nil, errFileUsage
		}
		dest = positional[0]
	}
	host, remotePath := splitDestination(dest)
	inv, err := sshcompat.Parse(append(flags, host))
	if err != nil {
		return nil, err
	}
	fi.inv = inv
	if fi.remote, err = filemode.SplitPath(remotePath); err != nil {
		return nil, err
	}
	if len(fi.remote) == 0 && fi.verb != verbLs && fi.verb != verbPut {
		return nil, errFileNoPath
	}
	return fi, nil
}

// splitDestination separates [user@]host from :path. The first colon after
// the user part (and outside IPv6 brackets) starts the path, so paths may
// contain colons and "[::1]:dir" works.
func splitDestination(dest string) (host, remotePath string) {
	start := 0
	if at := strings.LastIndex(dest, "@"); at >= 0 {
		start = at + 1
	}
	if start < len(dest) && dest[start] == '[' {
		if end := strings.IndexByte(dest[start:], ']'); end >= 0 {
			start += end
		}
	}
	if i := strings.Index(dest[start:], pathSeparator); i >= 0 {
		return dest[:start+i], dest[start+i+1:]
	}
	return dest, ""
}

// fileMain runs one file verb.
func fileMain(args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	fi, err := parseFile(args)
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	if fi.inv.Verbose > 0 {
		for _, f := range fi.inv.Ignored {
			fmt.Fprintf(stderr, "%s: ignoring unsupported ssh option %s\n", name, f)
		}
	}
	t, err := prepare(fi.inv, stderr)
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	defer t.close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// A running master lends its connection; otherwise dial our own.
	var stream io.ReadWriteCloser
	if mc := t.masterClient(); mc != nil {
		stream, err = mc.File(ctx)
		if errors.Is(err, master.ErrNotAccepted) {
			// The master was exiting: connect directly.
			t.log.Debug("connection master did not accept; connecting directly", "err", err)
		} else if err != nil {
			return sshcompat.ExitConnectionError, err
		}
	}
	if stream == nil {
		c, err := t.dial(ctx)
		if err != nil {
			return sshcompat.ExitConnectionError, err
		}
		defer c.Close()
		if c.HostKeyNew && !fi.inv.Quiet {
			fmt.Fprintf(stderr, "Warning: permanently added %s to the list of known hosts.\n", t.host.Address)
		}
		if stream, err = c.Mux.Open(ctx, channel.TypeFile, nil); err != nil {
			return sshcompat.ExitConnectionError, err
		}
	}
	fc, err := filemode.NewClient(ctx, stream)
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	defer fc.Close()
	var progress filemode.Progress
	if !fi.inv.Quiet {
		progress = newProgress(stderr)
	}
	if err := runFileVerb(ctx, fc, fi, stdout, progress); err != nil {
		if ctx.Err() != nil {
			return sshcompat.ExitConnectionError, ctx.Err()
		}
		return sshcompat.ExitConnectionError, err
	}
	return 0, nil
}

// runFileVerb executes the verb on an open client.
func runFileVerb(ctx context.Context, fc *filemode.Client, fi *fileInvocation, stdout io.Writer, progress filemode.Progress) error {
	remotePath := path.Join(fi.remote...)
	switch fi.verb {
	case verbLs:
		d, err := fc.WalkPath(ctx, filemode.RootHandle, fi.remote)
		if err != nil {
			return err
		}
		defer fc.CloseHandle(ctx, d)
		entries, err := fc.Readdir(ctx, d, filemode.WantType|filemode.WantSize|filemode.WantMode|filemode.WantMtime|filemode.WantOwner|filemode.WantGroup)
		if err != nil {
			return err
		}
		for _, e := range entries {
			fmt.Fprintln(stdout, formatEntry(e.Name, &e.Attrs))
		}
		return nil
	case verbStat:
		dir, name := splitRemote(fi.remote)
		d, err := fc.WalkPath(ctx, filemode.RootHandle, dir)
		if err != nil {
			return err
		}
		defer fc.CloseHandle(ctx, d)
		a, err := fc.Stat(ctx, d, name, filemode.WantAll)
		if err != nil {
			return err
		}
		fmt.Fprint(stdout, formatAttrs(remotePath, a))
		if a.Type == filemode.TypeSymlink {
			if target, err := fc.Readlink(ctx, d, name); err == nil {
				fmt.Fprintf(stdout, "target: %s\n", terminalSafe(target))
			}
		}
		return nil
	case verbMkdir:
		dir, name := splitRemote(fi.remote)
		d, err := fc.WalkPath(ctx, filemode.RootHandle, dir)
		if err != nil {
			return err
		}
		defer fc.CloseHandle(ctx, d)
		return fc.Mkdir(ctx, d, name, 0)
	case verbRm:
		return removeRemote(ctx, fc, fi.remote, fi.recursive)
	case verbGet:
		if fi.recursive {
			local := fi.local
			if st, err := os.Stat(local); err == nil && st.IsDir() {
				local = filepath.Join(local, fi.remote[len(fi.remote)-1])
			}
			return fc.GetTree(ctx, fi.remote, local, progress)
		}
		return fc.Get(ctx, fi.remote, fi.local, progress)
	case verbPut:
		if fi.recursive {
			remote := fi.remote
			h, err := fc.WalkPath(ctx, filemode.RootHandle, remote)
			if err == nil && h != filemode.RootHandle {
				fc.CloseHandle(ctx, h) // only probing that it exists
			}
			if err == nil || len(remote) == 0 {
				// An existing directory (or the root) receives the tree
				// under the local name, as cp -r does.
				remote = append(append([]string{}, remote...), filepath.Base(fi.local))
			}
			return fc.PutTree(ctx, fi.local, remote, progress)
		}
		return fc.Put(ctx, fi.local, fi.remote, progress)
	}
	return fmt.Errorf("%w %q", errFileUnknown, fi.verb)
}

// splitRemote separates the parent components from the last one.
func splitRemote(comps []string) ([]string, string) {
	return comps[:len(comps)-1], comps[len(comps)-1]
}

// removeRemote removes a file, or with recursive a tree.
func removeRemote(ctx context.Context, fc *filemode.Client, comps []string, recursive bool) error {
	if recursive {
		return fc.RemoveTree(ctx, comps)
	}
	dir, name := splitRemote(comps)
	d, err := fc.WalkPath(ctx, filemode.RootHandle, dir)
	if err != nil {
		return err
	}
	defer fc.CloseHandle(ctx, d)
	a, err := fc.Stat(ctx, d, name, filemode.WantType)
	if err != nil {
		return err
	}
	if a.Type == filemode.TypeDirectory {
		return fmt.Errorf("%s: %w", path.Join(comps...), errFileIsDir)
	}
	return fc.Unlink(ctx, d, name, 0)
}

// typeLetters spell the type attribute in listings, ls -l style.
var typeLetters = map[uint8]byte{
	filemode.TypeRegular: '-', filemode.TypeDirectory: 'd', filemode.TypeSymlink: 'l', filemode.TypeSocket: 's',
	filemode.TypeCharDevice: 'c', filemode.TypeBlockDevice: 'b', filemode.TypeFIFO: 'p', filemode.TypeSpecial: '?', filemode.TypeUnknown: '?',
}

// formatEntry is one ls line: type and mode, owner, group, size, mtime, name.
func formatEntry(name string, a *filemode.Attrs) string {
	mode := os.FileMode(0)
	if a.Mode != nil {
		mode = os.FileMode(*a.Mode & 0o777)
	}
	letter, ok := typeLetters[a.Type]
	if !ok {
		letter = '?'
	}
	var size uint64
	if a.Size != nil {
		size = *a.Size
	}
	when := ""
	if a.Mtime != nil {
		when = time.Unix(a.Mtime.Sec, int64(a.Mtime.Nsec)).Format(lsTimeFormat)
	}
	owner, group := "-", "-"
	if a.Owner != nil {
		owner = terminalSafe(*a.Owner)
	}
	if a.Group != nil {
		group = terminalSafe(*a.Group)
	}
	return fmt.Sprintf("%c%s %-8s %-8s %10d %s %s", letter, mode.String()[1:], owner, group, size, when, terminalSafe(name))
}

// lsTimeFormat is the mtime column.
const lsTimeFormat = "2006-01-02 15:04"

// formatAttrs prints every provided attribute, one per line.
func formatAttrs(p string, a *filemode.Attrs) string {
	var b strings.Builder
	fmt.Fprintf(&b, "path: %s\ntype: %s\n", terminalSafe(p), typeName(a.Type))
	if a.Size != nil {
		fmt.Fprintf(&b, "size: %d\n", *a.Size)
	}
	if a.Alloc != nil {
		fmt.Fprintf(&b, "alloc: %d\n", *a.Alloc)
	}
	if a.Mode != nil {
		fmt.Fprintf(&b, "mode: %04o\n", *a.Mode)
	}
	if a.Owner != nil {
		fmt.Fprintf(&b, "owner: %s\n", terminalSafe(*a.Owner))
	}
	if a.Group != nil {
		fmt.Fprintf(&b, "group: %s\n", terminalSafe(*a.Group))
	}
	if a.Nlink != nil {
		fmt.Fprintf(&b, "nlink: %d\n", *a.Nlink)
	}
	for _, t := range []struct {
		name string
		t    *filemode.Time
	}{{"atime", a.Atime}, {"mtime", a.Mtime}, {"ctime", a.Ctime}, {"btime", a.Btime}} {
		if t.t != nil {
			fmt.Fprintf(&b, "%s: %s\n", t.name, time.Unix(t.t.Sec, int64(t.t.Nsec)).Format(time.RFC3339Nano))
		}
	}
	return b.String()
}

var typeNames = map[uint8]string{
	filemode.TypeRegular: "regular", filemode.TypeDirectory: "directory", filemode.TypeSymlink: "symlink", filemode.TypeSocket: "socket",
	filemode.TypeCharDevice: "char device", filemode.TypeBlockDevice: "block device", filemode.TypeFIFO: "fifo", filemode.TypeSpecial: "special", filemode.TypeUnknown: "unknown",
}

func typeName(t uint8) string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return fmt.Sprintf("type %d", t)
}

// newProgress prints transfer progress lines to w.
func newProgress(w io.Writer) filemode.Progress {
	return func(p string, done, total int64) {
		p = terminalSafe(p)
		switch {
		case total == 0:
			fmt.Fprintf(w, "%s\n", p)
		case done >= total:
			fmt.Fprintf(w, "%s: %s\n", p, humanSize(total))
		default:
			fmt.Fprintf(w, "%s: %s / %s (%d%%)\n", p, humanSize(done), humanSize(total), done*100/total)
		}
	}
}

// humanSize formats a byte count in binary units.
func humanSize(n int64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	v := float64(n)
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d %s", n, units[i])
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}

// terminalSafe returns s unchanged when it is printable UTF-8 and quoted
// with Go escapes otherwise: names, owners and link targets come from the
// server, and a control sequence in one must not reach the terminal
// (scp's CVE-2019-6109).
func terminalSafe(s string) string {
	if !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return strconv.Quote(s)
	}
	return s
}
