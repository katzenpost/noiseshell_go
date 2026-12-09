//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package term

import "golang.org/x/sys/unix"

const (
	getReq = unix.TIOCGETA
	setReq = unix.TIOCSETA
	// iutf8 does not exist on the BSDs; a zero flag is skipped.
	iutf8 = 0
)

func flags(t *unix.Termios) (iflag, oflag, cflag, lflag uint64) {
	return uint64(t.Iflag), uint64(t.Oflag), uint64(t.Cflag), uint64(t.Lflag)
}

func setFlags(t *unix.Termios, iflag, oflag, cflag, lflag uint64) {
	t.Iflag, t.Oflag, t.Cflag, t.Lflag = flagWord(iflag), flagWord(oflag), flagWord(cflag), flagWord(lflag)
}

func speeds(t *unix.Termios) (in, out uint32) { return uint32(t.Ispeed), uint32(t.Ospeed) }

func setSpeeds(t *unix.Termios, in, out uint32) {
	if in != 0 {
		t.Ispeed = speedWord(in)
	}
	if out != 0 {
		t.Ospeed = speedWord(out)
	}
}
