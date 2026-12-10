package forward

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/katzenpost/noiseshell_go/frame"
)

// DirectTCP is the open params of a direct_tcp channel (RFC 4254 7.2
// direct-tcpip): connect to Host:Port on behalf of OrigHost:OrigPort.
type DirectTCP struct {
	Host     string `cbor:"0,keyasint"`
	Port     uint32 `cbor:"1,keyasint"`
	OrigHost string `cbor:"2,keyasint,omitempty"`
	OrigPort uint32 `cbor:"3,keyasint,omitempty"`
}

// ForwardedTCP is the open params of a forwarded_tcp channel (RFC 4254 7.2
// forwarded-tcpip): a connection accepted on BindAddr:BindPort from
// OrigHost:OrigPort.
type ForwardedTCP struct {
	BindAddr string `cbor:"0,keyasint"`
	BindPort uint32 `cbor:"1,keyasint"`
	OrigHost string `cbor:"2,keyasint,omitempty"`
	OrigPort uint32 `cbor:"3,keyasint,omitempty"`
}

// TCPIPForward is the params of the tcpip_forward and cancel_tcpip_forward
// global requests: listen on Addr:Port on the server. Port 0 asks the
// server to choose; the reply carries it.
type TCPIPForward struct {
	Addr string `cbor:"0,keyasint"`
	Port uint32 `cbor:"1,keyasint"`
}

// TCPIPForwardReply is the reply params of tcpip_forward.
type TCPIPForwardReply struct {
	Port uint32 `cbor:"0,keyasint"`
}

// Marshal encodes params with the frame encoder.
func Marshal(v any) (frame.Params, error) {
	p, err := frame.EncMode.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("forward: encode %T: %w", v, err)
	}
	return p, nil
}

// Unmarshal decodes params strictly.
func Unmarshal(p frame.Params, v any) error {
	if len(p) == 0 {
		return errors.New("forward: empty params")
	}
	if err := frame.DecMode.Unmarshal(p, v); err != nil {
		return fmt.Errorf("forward: decode %T: %w", v, err)
	}
	return nil
}

// ErrSpec is a malformed -L, -R or -D argument.
var ErrSpec = errors.New("forward: bad forwarding specification")

// Spec is one parsed -L or -R argument: listen on BindAddr:BindPort and
// connect to Host:Port. For -D (Dynamic) Host and Port are unused.
type Spec struct {
	BindAddr string
	BindPort uint32
	Host     string
	Port     uint32
	Dynamic  bool
}

// ParseLocal parses "[bind_address:]port:host:hostport" (-L and -R).
func ParseLocal(s string) (Spec, error) {
	fields, err := splitSpec(s)
	if err != nil {
		return Spec{}, err
	}
	var sp Spec
	switch len(fields) {
	case 3:
		fields = append([]string{bindEmpty}, fields...)
	case 4:
	default:
		return Spec{}, fmt.Errorf("%w: %q", ErrSpec, s)
	}
	sp.BindAddr = fields[0]
	if sp.BindPort, err = parsePort(fields[1]); err != nil {
		return Spec{}, fmt.Errorf("%w: %q: %v", ErrSpec, s, err)
	}
	sp.Host = fields[2]
	if sp.Host == "" {
		return Spec{}, fmt.Errorf("%w: %q: empty host", ErrSpec, s)
	}
	if sp.Port, err = parsePort(fields[3]); err != nil || sp.Port == 0 {
		return Spec{}, fmt.Errorf("%w: %q: bad destination port", ErrSpec, s)
	}
	return sp, nil
}

// ParseDynamic parses "[bind_address:]port" (-D).
func ParseDynamic(s string) (Spec, error) {
	fields, err := splitSpec(s)
	if err != nil {
		return Spec{}, err
	}
	sp := Spec{Dynamic: true}
	switch len(fields) {
	case 1:
		fields = append([]string{bindEmpty}, fields...)
	case 2:
	default:
		return Spec{}, fmt.Errorf("%w: %q", ErrSpec, s)
	}
	sp.BindAddr = fields[0]
	if sp.BindPort, err = parsePort(fields[1]); err != nil {
		return Spec{}, fmt.Errorf("%w: %q: %v", ErrSpec, s, err)
	}
	return sp, nil
}

// splitSpec splits on ":" (or "/" as ssh allows) keeping a bracketed IPv6
// literal together.
func splitSpec(s string) ([]string, error) {
	sep := specSeparator
	if strings.Contains(s, specSeparatorAlt) && !strings.Contains(s, specSeparator) {
		sep = specSeparatorAlt
	}
	var fields []string
	for s != "" {
		if s[0] == '[' {
			end := strings.IndexByte(s, ']')
			if end < 0 {
				return nil, fmt.Errorf("%w: unbalanced bracket", ErrSpec)
			}
			fields = append(fields, s[1:end])
			s = s[end+1:]
			if s == "" {
				break
			}
			if !strings.HasPrefix(s, sep) {
				return nil, fmt.Errorf("%w: text after bracket", ErrSpec)
			}
			s = s[len(sep):]
			if s == "" {
				fields = append(fields, "")
			}
			continue
		}
		i := strings.Index(s, sep)
		if i < 0 {
			fields = append(fields, s)
			break
		}
		fields = append(fields, s[:i])
		s = s[i+len(sep):]
		if s == "" {
			fields = append(fields, "")
		}
	}
	return fields, nil
}

func parsePort(s string) (uint32, error) {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n > MaxPort {
		return 0, fmt.Errorf("port %q", s)
	}
	return uint32(n), nil
}

// ListenAddr maps a spec's bind address to what net.Listen wants: the
// loopback name when empty, every interface for "*", else as given.
func ListenAddr(bind string, port uint32) string {
	switch bind {
	case bindEmpty:
		bind = LoopbackBind
	case bindAny:
		bind = ""
	}
	return net.JoinHostPort(bind, strconv.FormatUint(uint64(port), 10))
}

// IsWildcard reports whether a bind address means every interface.
func IsWildcard(bind string) bool {
	return bind == bindAny || bind == bindAny4 || bind == bindAny6
}

// splitOrigin returns the host and port of a remote address string.
func splitOrigin(addr net.Addr) (string, uint32) {
	if addr == nil {
		return "", 0
	}
	h, p, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String(), 0
	}
	n, _ := strconv.ParseUint(p, 10, 32)
	return h, uint32(n)
}
