package main

import (
	"context"
	"os"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/sshcompat"
	"github.com/katzenpost/noiseshell_go/term"
)

// wantTTY applies ssh's rules: -T never; -tt always; -t when stdin is a
// terminal; otherwise only for an interactive shell on a terminal.
func wantTTY(inv *sshcompat.Invocation, stdinIsTTY bool) bool {
	switch {
	case inv.NoPTY:
		return false
	case inv.ForceTTY >= sshcompat.MaxForceTTY:
		return true
	case inv.ForceTTY == 1:
		return stdinIsTTY
	}
	return inv.Command == "" && stdinIsTTY
}

// ptyRequest describes the local terminal (or a default size when stdin
// is not one, as with -tt).
func ptyRequest(stdin *os.File) *channel.PTY {
	req := &channel.PTY{Term: term.Term(), Cols: defaultCols, Rows: defaultRows}
	if stdin == nil || !term.IsTerminal(int(stdin.Fd())) {
		return req
	}
	fd := int(stdin.Fd())
	if s, err := term.GetSize(fd); err == nil {
		req.Cols, req.Rows, req.XPixels, req.YPixels = s.Cols, s.Rows, s.XPixels, s.YPixels
	}
	if m, err := term.ReadModes(fd); err == nil {
		req.Modes = m
	}
	return req
}

// terminalSession puts the local terminal into raw mode for the duration
// of a pty session and forwards its resizes. It returns the restore
// function (never nil) and the resize channel (nil when stdin is not a
// terminal).
func terminalSession(ctx context.Context, stdin *os.File) (restore func(), resize <-chan channel.Winch) {
	restore = func() {}
	if stdin == nil || !term.IsTerminal(int(stdin.Fd())) {
		return restore, nil
	}
	fd := int(stdin.Fd())
	if r, err := term.Raw(fd); err == nil {
		restore = func() { r() }
	}
	sizes := term.WatchResize(ctx, fd)
	out := make(chan channel.Winch, 1)
	go func() {
		defer close(out)
		for s := range sizes {
			w := channel.Winch{Cols: s.Cols, Rows: s.Rows, XPixels: s.XPixels, YPixels: s.YPixels}
			select {
			case out <- w:
			default:
				select {
				case <-out:
				default:
				}
				out <- w
			}
		}
	}()
	return restore, out
}
