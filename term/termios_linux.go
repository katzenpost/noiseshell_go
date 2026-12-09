package term

import "golang.org/x/sys/unix"

const (
	getReq = unix.TCGETS
	setReq = unix.TCSETS
	// iutf8 is Linux-only.
	iutf8 = unix.IUTF8
)

func flags(t *unix.Termios) (iflag, oflag, cflag, lflag uint64) {
	return uint64(t.Iflag), uint64(t.Oflag), uint64(t.Cflag), uint64(t.Lflag)
}

func setFlags(t *unix.Termios, iflag, oflag, cflag, lflag uint64) {
	t.Iflag, t.Oflag, t.Cflag, t.Lflag = uint32(iflag), uint32(oflag), uint32(cflag), uint32(lflag)
}

// speeds on Linux live in the CBAUD bits of Cflag, which the flag words
// above already carry; the separate fields are left alone.
func speeds(*unix.Termios) (in, out uint32)   { return 0, 0 }
func setSpeeds(*unix.Termios, uint32, uint32) {}
