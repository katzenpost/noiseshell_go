package term

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"
)

// IsTerminal reports whether fd is a terminal.
func IsTerminal(fd int) bool { return term.IsTerminal(fd) }

// Size is a terminal's size in cells and, when known, pixels.
type Size struct {
	Cols, Rows       uint32
	XPixels, YPixels uint32
}

// GetSize returns the terminal's size.
func GetSize(fd int) (Size, error) {
	cols, rows, err := term.GetSize(fd)
	if err != nil {
		return Size{}, err
	}
	return Size{Cols: uint32(cols), Rows: uint32(rows)}, nil
}

// Raw puts the terminal into raw mode and returns the function that
// restores it. Callers defer the restore so the terminal is sane on exit.
func Raw(fd int) (restore func() error, err error) {
	st, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	return func() error { return term.Restore(fd, st) }, nil
}

// WatchResize delivers the terminal's size on every SIGWINCH until ctx
// ends. The channel is unbuffered beyond one pending size: a burst of
// resizes collapses to the latest.
func WatchResize(ctx context.Context, fd int) <-chan Size {
	out := make(chan Size, 1)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGWINCH)
	go func() {
		defer signal.Stop(sig)
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case <-sig:
				s, err := GetSize(fd)
				if err != nil {
					continue
				}
				select {
				case out <- s:
				default:
					// Drop the stale pending size for the new one.
					select {
					case <-out:
					default:
					}
					out <- s
				}
			}
		}
	}()
	return out
}

// Term is $TERM or DefaultTerm.
func Term() string {
	if t := os.Getenv(EnvTerm); t != "" {
		return t
	}
	return DefaultTerm
}
