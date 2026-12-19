package main

import (
	"context"
	"io"
	"os"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/predict"
	"github.com/katzenpost/noiseshell_go/sshcompat"
	"github.com/katzenpost/noiseshell_go/term"
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/quic"
	"github.com/katzenpost/noiseshell_go/transport/tcp"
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

// predictMode is the session's predictive echo mode (phase 5b): --predict
// when given, else adaptive (mosh's default) when the session has a pty
// and the output is a terminal; nil predicts nothing.
func predictMode(inv *sshcompat.Invocation, ptyReq *channel.PTY, stdout io.Writer) (*predict.Mode, error) {
	if inv.Predict != "" {
		m, err := predict.ParseMode(inv.Predict)
		if err != nil {
			return nil, err
		}
		if ptyReq == nil {
			return nil, nil
		}
		return &m, nil
	}
	f, ok := stdout.(*os.File)
	if ptyReq == nil || !ok || !term.IsTerminal(int(f.Fd())) {
		return nil, nil
	}
	m := predict.Adaptive
	return &m, nil
}

// modeName and parseMode carry a mode to the connection master.
func modeName(m *predict.Mode) string {
	if m == nil {
		return ""
	}
	return m.String()
}

func parseMode(s string) (*predict.Mode, error) {
	if s == "" {
		return nil, nil
	}
	m, err := predict.ParseMode(s)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// roamer is how a session moves the connection when the server goes
// silent: QUIC connection migration to a fresh socket (phase 5c); other
// transports cannot.
func roamer(c transport.Conn) func(context.Context) error {
	qc, ok := c.(*quic.Conn)
	if !ok {
		return nil
	}
	return func(ctx context.Context) error { return qc.Migrate(ctx, "") }
}

// lateNote is what the "last contact" banner adds on a session to h when
// a network change would strand it: a TCP connection stays on the
// address it was opened from, so over the tcp transport the banner says
// the session will not follow the client, rather than count as if it
// might. Other transports add nothing.
func lateNote(h config.Host) string {
	if h.Transport != transport.NameTCP {
		return ""
	}
	if network, _, err := tcp.SplitAddress(h.Address); err != nil || network != tcp.NetworkTCP {
		return ""
	}
	return msgTCPLate
}
