package sshcompat

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ErrUsage wraps every command-line error; callers exit with
// ExitConnectionError.
var ErrUsage = errors.New("usage")

// Option is one -o key=value.
type Option struct {
	Key   string
	Value string
}

// Invocation is a parsed noisesh command line.
type Invocation struct {
	User string // -l, else the user@ prefix of the destination
	Host string
	Port int // 0 when not given
	IPv4 bool
	IPv6 bool

	Options    []Option // -o, in order, repeats kept
	Identities []string // -i, in order

	NoPTY    bool // -T
	ForceTTY int  // number of -t, at most MaxForceTTY
	Quiet    bool // -q
	Verbose  int  // number of -v, at most MaxVerbose

	PrintConfig  bool   // -G
	StdioForward string // -W host:port
	JumpHosts    string // -J
	Subsystem    bool   // -s: the command names a subsystem
	NoCommand    bool   // -N
	StdinNull    bool   // -n
	ConfigFile   string // -F
	LogFile      string // -E
	// Port forwardings, as given: -L [bind:]port:host:hostport, -R the
	// same, -D [bind:]port.
	LocalForwards   []string // -L
	RemoteForwards  []string // -R
	DynamicForwards []string // -D
	Version         bool     // -V or --version
	Help            bool     // -h or --help
	PassphraseFD    int      // --passphrase-fd N, NoFD when absent
	Predict         string   // --predict MODE, empty when absent

	// Ignored lists accepted ssh flags noisesh does not act on, with their
	// arguments, for a warning under -v.
	Ignored []string

	// Command is every argument after the destination joined with single
	// spaces; empty means an interactive shell.
	Command string
}

// Parse parses args (without argv[0]).
func Parse(args []string) (*Invocation, error) {
	inv := &Invocation{PassphraseFD: NoFD}
	endOfOptions := false
	i := 0
	for i < len(args) {
		a := args[i]
		if a == endOfOpts {
			endOfOptions = true
			i++
			break
		}
		if a == longVersion {
			inv.Version = true
			return inv, nil
		}
		if a == longHelp || a == shortHelp {
			inv.Help = true
			return inv, nil
		}
		if v, ok := strings.CutPrefix(a, LongPassphraseFD); ok && (v == "" || v[0] == '=') {
			if v == "" {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("%w: %s requires an argument", ErrUsage, LongPassphraseFD)
				}
				v, i = args[i+1], i+1
			} else {
				v = v[1:]
			}
			fd, err := strconv.Atoi(v)
			if err != nil || fd < 0 {
				return nil, fmt.Errorf("%w: bad file descriptor %q", ErrUsage, v)
			}
			inv.PassphraseFD = fd
			i++
			continue
		}
		if v, ok := strings.CutPrefix(a, LongPredict); ok && (v == "" || v[0] == '=') {
			if v == "" {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("%w: %s requires an argument", ErrUsage, LongPredict)
				}
				v, i = args[i+1], i+1
			} else {
				v = v[1:]
			}
			inv.Predict = v
			i++
			continue
		}
		if len(a) < 2 || a[0] != '-' {
			break
		}
		consumed, err := inv.cluster(a[1:], args[i+1:])
		if err != nil {
			return nil, err
		}
		i += 1 + consumed
	}
	if inv.Version || inv.Help {
		return inv, nil
	}
	if i >= len(args) {
		return nil, fmt.Errorf("%w: no destination given", ErrUsage)
	}
	if err := inv.destination(args[i], endOfOptions); err != nil {
		return nil, err
	}
	inv.Command = strings.Join(args[i+1:], commandSeparator)
	return inv, nil
}

// cluster parses one argument's option letters. rest is the remaining argv
// for detached values; it returns how many of them were consumed.
func (inv *Invocation) cluster(letters string, rest []string) (int, error) {
	for j := 0; j < len(letters); j++ {
		c := letters[j]
		switch {
		case strings.IndexByte(OptWithArg, c) >= 0:
			if j+1 < len(letters) {
				return 0, inv.apply(c, letters[j+1:])
			}
			if len(rest) == 0 {
				return 0, fmt.Errorf("%w: option -%c requires an argument", ErrUsage, c)
			}
			return 1, inv.apply(c, rest[0])
		case strings.IndexByte(OptNoArg, c) >= 0:
			if err := inv.apply(c, ""); err != nil {
				return 0, err
			}
		default:
			return 0, fmt.Errorf("%w: unknown option -%c", ErrUsage, c)
		}
	}
	return 0, nil
}

func (inv *Invocation) apply(c byte, val string) error {
	switch c {
	case 'l':
		inv.User = val
	case 'p':
		n, err := strconv.Atoi(val)
		if err != nil || n < minPort || n > maxPort {
			return fmt.Errorf("%w: bad port %q", ErrUsage, val)
		}
		inv.Port = n
	case '4':
		inv.IPv4 = true
	case '6':
		inv.IPv6 = true
	case 'o':
		inv.Options = append(inv.Options, splitOption(val))
	case 'i':
		inv.Identities = append(inv.Identities, val)
	case 'T':
		inv.NoPTY = true
	case 't':
		if inv.ForceTTY < MaxForceTTY {
			inv.ForceTTY++
		}
	case 'q':
		inv.Quiet = true
	case 'v':
		if inv.Verbose < MaxVerbose {
			inv.Verbose++
		}
	case 'G':
		inv.PrintConfig = true
	case 'W':
		inv.StdioForward = val
	case 'J':
		inv.JumpHosts = val
	case 's':
		inv.Subsystem = true
	case 'N':
		inv.NoCommand = true
	case 'n':
		inv.StdinNull = true
	case 'F':
		inv.ConfigFile = val
	case 'E':
		inv.LogFile = val
	case 'L':
		inv.LocalForwards = append(inv.LocalForwards, val)
	case 'R':
		inv.RemoteForwards = append(inv.RemoteForwards, val)
	case 'D':
		inv.DynamicForwards = append(inv.DynamicForwards, val)
	case 'V':
		inv.Version = true
	default:
		flag := "-" + string(c)
		if val != "" {
			flag += " " + val
		}
		inv.Ignored = append(inv.Ignored, flag)
	}
	return nil
}

// splitOption splits "Key=Value" or "Key Value".
func splitOption(s string) Option {
	if k, v, ok := strings.Cut(s, optionSeparator); ok {
		return Option{Key: k, Value: v}
	}
	k, v, _ := strings.Cut(s, " ")
	return Option{Key: k, Value: strings.TrimSpace(v)}
}

// destination parses [user@]host. -l takes precedence over user@, as in
// ssh.c. A destination starting with "-" is refused unless "--" preceded it.
func (inv *Invocation) destination(dest string, afterEndOfOptions bool) error {
	if !afterEndOfOptions && strings.HasPrefix(dest, "-") {
		return fmt.Errorf("%w: strange hostname %q", ErrUsage, dest)
	}
	host := dest
	if idx := strings.LastIndex(dest, userSeparator); idx >= 0 {
		if idx == 0 {
			return fmt.Errorf("%w: empty user in %q", ErrUsage, dest)
		}
		if inv.User == "" {
			inv.User = dest[:idx]
		}
		host = dest[idx+1:]
	}
	if host == "" {
		return fmt.Errorf("%w: empty hostname in %q", ErrUsage, dest)
	}
	inv.Host = host
	return nil
}

// OptionValues returns the values of every -o with the given key,
// compared case-insensitively as ssh does.
func (inv *Invocation) OptionValues(key string) []string {
	var out []string
	for _, o := range inv.Options {
		if strings.EqualFold(o.Key, key) {
			out = append(out, o.Value)
		}
	}
	return out
}
