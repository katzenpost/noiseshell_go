// Package term is the client's terminal handling and the server's
// pseudo-terminal setup: raw mode with restore, window size and SIGWINCH
// as winch requests, and RFC 4254 section 8 terminal modes (the "modes" of
// a pty request) encoded from the local termios and applied to the remote
// pty so the shell starts with the same line discipline. Phase 5 adds the
// terminal emulator model behind predictive local echo (PLAN section 3.4).
//
// Platform differences live in termios_linux.go and termios_bsd.go: the
// ioctl request numbers, the width of the termios flag words, where line
// speeds live, and which flags exist (IUTF8 is Linux-only).
package term
