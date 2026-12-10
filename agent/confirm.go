package agent

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"
)

// terminal is what a confirm prompt needs of the controlling terminal.
type terminal interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
	// DiscardInput drops the input typed but not yet read (TCIFLUSH), so
	// a line typed before a prompt appeared cannot answer it.
	DiscardInput() error
}

// TerminalConfirmer prompts on the controlling terminal; it returns nil
// (so confirm-required keys are refused) when there is no terminal, as
// ssh-agent does.
func TerminalConfirmer() Confirmer {
	tty, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
	if err != nil {
		return nil
	}
	isTTY := term.IsTerminal(int(tty.Fd()))
	tty.Close()
	if !isTTY {
		return nil
	}
	return ttyConfirmer(openTTY)
}

func openTTY() (terminal, error) {
	f, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return ttyFile{f}, nil
}

type ttyFile struct{ *os.File }

func (t ttyFile) DiscardInput() error { return discardInput(int(t.Fd())) }

// ttyConfirmer asks one prompt at a time on the terminal open returns.
// The prompt is bound to its request's ctx (Store.ask's timeout): a
// request whose ctx ends while it waits for its turn is never shown, the
// input typed before the prompt appears is discarded, and the read ends
// when ctx does. Models: models/tla_plus/agent (AgentConfirm, Fixed = TRUE).
func ttyConfirmer(open func() (terminal, error)) Confirmer {
	turn := make(chan struct{}, 1)
	return func(ctx context.Context, dest, fingerprint, op string) (bool, error) {
		select {
		case turn <- struct{}{}:
		case <-ctx.Done():
			return false, ctx.Err()
		}
		defer func() { <-turn }()
		if err := ctx.Err(); err != nil {
			return false, err // the turn came, but the request had ended
		}
		tty, err := open()
		if err != nil {
			return false, err
		}
		defer tty.Close()
		if err := tty.DiscardInput(); err != nil {
			return false, err
		}
		if d, ok := ctx.Deadline(); ok {
			_ = tty.SetReadDeadline(d)
		}
		stop := context.AfterFunc(ctx, func() { _ = tty.SetReadDeadline(time.Now()) })
		defer stop()
		if dest == "" {
			dest = "(unspecified)"
		}
		fmt.Fprintf(tty, ConfirmPrompt, fingerprint, dest, op)
		line, err := bufio.NewReader(tty).ReadString('\n')
		if err != nil {
			// Say so, so a late answer to the prompt left on screen is
			// not mistaken for one that counted.
			fmt.Fprint(tty, ConfirmExpired)
			return false, err
		}
		return strings.TrimSpace(line) == confirmYes, nil
	}
}
