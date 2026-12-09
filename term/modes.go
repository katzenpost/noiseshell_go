package term

import (
	"golang.org/x/sys/unix"
)

// word selects a termios flag word.
type word int

const (
	wordI word = iota
	wordO
	wordC
	wordL
)

// flagMode maps an opcode to a bit in one flag word.
type flagMode struct {
	w   word
	bit uint64
}

// flagModes is the opcode table for boolean modes. A zero bit (a flag the
// platform lacks) is skipped in both directions.
var flagModes = map[uint8]flagMode{
	OpIGNPAR: {wordI, unix.IGNPAR}, OpPARMRK: {wordI, unix.PARMRK}, OpINPCK: {wordI, unix.INPCK},
	OpISTRIP: {wordI, unix.ISTRIP}, OpINLCR: {wordI, unix.INLCR}, OpIGNCR: {wordI, unix.IGNCR},
	OpICRNL: {wordI, unix.ICRNL}, OpIXON: {wordI, unix.IXON}, OpIXANY: {wordI, unix.IXANY},
	OpIXOFF: {wordI, unix.IXOFF}, OpIMAXBEL: {wordI, unix.IMAXBEL}, OpIUTF8: {wordI, iutf8},
	OpISIG: {wordL, unix.ISIG}, OpICANON: {wordL, unix.ICANON}, OpECHO: {wordL, unix.ECHO},
	OpECHOE: {wordL, unix.ECHOE}, OpECHOK: {wordL, unix.ECHOK}, OpECHONL: {wordL, unix.ECHONL},
	OpNOFLSH: {wordL, unix.NOFLSH}, OpTOSTOP: {wordL, unix.TOSTOP}, OpIEXTEN: {wordL, unix.IEXTEN},
	OpECHOCTL: {wordL, unix.ECHOCTL}, OpECHOKE: {wordL, unix.ECHOKE}, OpPENDIN: {wordL, unix.PENDIN},
	OpOPOST: {wordO, unix.OPOST}, OpONLCR: {wordO, unix.ONLCR}, OpOCRNL: {wordO, unix.OCRNL},
	OpONOCR: {wordO, unix.ONOCR}, OpONLRET: {wordO, unix.ONLRET},
	OpCS7: {wordC, unix.CS7}, OpCS8: {wordC, unix.CS8}, OpPARENB: {wordC, unix.PARENB}, OpPARODD: {wordC, unix.PARODD},
}

// ccModes maps the V* opcodes to indices in the control character array.
var ccModes = map[uint8]int{
	OpVINTR: unix.VINTR, OpVQUIT: unix.VQUIT, OpVERASE: unix.VERASE, OpVKILL: unix.VKILL,
	OpVEOF: unix.VEOF, OpVEOL: unix.VEOL, OpVEOL2: unix.VEOL2, OpVSTART: unix.VSTART,
	OpVSTOP: unix.VSTOP, OpVSUSP: unix.VSUSP, OpVREPRINT: unix.VREPRINT, OpVWERASE: unix.VWERASE,
	OpVLNEXT: unix.VLNEXT, OpVDISCARD: unix.VDISCARD,
}

// ReadModes encodes the terminal on fd as RFC 4254 modes.
func ReadModes(fd int) (Modes, error) {
	t, err := unix.IoctlGetTermios(fd, getReq)
	if err != nil {
		return nil, err
	}
	return modesFrom(t), nil
}

func modesFrom(t *unix.Termios) Modes {
	m := Modes{}
	iflag, oflag, cflag, lflag := flags(t)
	words := [...]uint64{wordI: iflag, wordO: oflag, wordC: cflag, wordL: lflag}
	for op, f := range flagModes {
		if f.bit == 0 {
			continue
		}
		if words[f.w]&f.bit != 0 {
			m[op] = 1
		} else {
			m[op] = 0
		}
	}
	for op, idx := range ccModes {
		if idx < len(t.Cc) {
			m[op] = uint32(t.Cc[idx])
		}
	}
	if in, out := speeds(t); in != 0 || out != 0 {
		m[OpISPEED], m[OpOSPEED] = in, out
	}
	return m
}

// ApplyModes sets the modes on the terminal at fd (the server's pty
// slave), leaving everything the map does not mention as it was.
func ApplyModes(fd int, m Modes) error {
	t, err := unix.IoctlGetTermios(fd, getReq)
	if err != nil {
		return err
	}
	applyTo(t, m)
	return unix.IoctlSetTermios(fd, setReq, t)
}

func applyTo(t *unix.Termios, m Modes) {
	iflag, oflag, cflag, lflag := flags(t)
	words := [...]uint64{wordI: iflag, wordO: oflag, wordC: cflag, wordL: lflag}
	for op, v := range m {
		if f, ok := flagModes[op]; ok && f.bit != 0 {
			if v != 0 {
				words[f.w] |= f.bit
			} else {
				words[f.w] &^= f.bit
			}
			continue
		}
		if idx, ok := ccModes[op]; ok && idx < len(t.Cc) {
			t.Cc[idx] = uint8(v)
		}
	}
	setFlags(t, words[wordI], words[wordO], words[wordC], words[wordL])
	setSpeeds(t, m[OpISPEED], m[OpOSPEED])
}
