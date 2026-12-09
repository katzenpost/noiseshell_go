package term

// RFC 4254 section 8 opcodes; the ones noisesh encodes and applies. The
// gaps (VDSUSP, VFLUSH, VSWTCH, VSTATUS, IUCLC, XCASE, OLCUC) are
// platform-specific and not carried.
const (
	OpVINTR    = 1
	OpVQUIT    = 2
	OpVERASE   = 3
	OpVKILL    = 4
	OpVEOF     = 5
	OpVEOL     = 6
	OpVEOL2    = 7
	OpVSTART   = 8
	OpVSTOP    = 9
	OpVSUSP    = 10
	OpVREPRINT = 12
	OpVWERASE  = 13
	OpVLNEXT   = 14
	OpVDISCARD = 18
	OpIGNPAR   = 30
	OpPARMRK   = 31
	OpINPCK    = 32
	OpISTRIP   = 33
	OpINLCR    = 34
	OpIGNCR    = 35
	OpICRNL    = 36
	OpIXON     = 38
	OpIXANY    = 39
	OpIXOFF    = 40
	OpIMAXBEL  = 41
	OpIUTF8    = 42
	OpISIG     = 50
	OpICANON   = 51
	OpECHO     = 53
	OpECHOE    = 54
	OpECHOK    = 55
	OpECHONL   = 56
	OpNOFLSH   = 57
	OpTOSTOP   = 58
	OpIEXTEN   = 59
	OpECHOCTL  = 60
	OpECHOKE   = 61
	OpPENDIN   = 62
	OpOPOST    = 70
	OpONLCR    = 72
	OpOCRNL    = 73
	OpONOCR    = 74
	OpONLRET   = 75
	OpCS7      = 90
	OpCS8      = 91
	OpPARENB   = 92
	OpPARODD   = 93
	OpISPEED   = 128
	OpOSPEED   = 129
)

// Modes is the modes map of a pty request: RFC 4254 section 8 opcode to
// value (a control character for the V* opcodes, 0 or 1 for flags, a baud
// rate for speeds). It has the same underlying type as channel.PTY.Modes.
type Modes map[uint8]uint32

// DefaultTerm is the TERM sent when the environment has none.
const DefaultTerm = "vt100"

// EnvTerm is the environment variable carrying the terminal type.
const EnvTerm = "TERM"
