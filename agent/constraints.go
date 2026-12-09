package agent

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/protocol"
)

// ErrBadConstraint: an add whose constraints are malformed, repeat
// themselves or contradict each other or the key.
var ErrBadConstraint = errors.New("agent: bad constraint")

// protocolPrefix marks a host constraint that is a canonical protocol
// string rather than a host:port.
const protocolPrefix = "Noise_"

// checkHosts validates a key's host constraints at add time. Each entry is
// either a dialed host:port (port 1..65535) or a canonical protocol string
// (section 1 of the spec) whose kind and static scheme are the key's own:
// a protocol the key cannot take part in would make the constraint
// unsatisfiable. No two entries may name the same destination, including
// the same host:port spelled differently (host case, leading zeros in the
// port) since only one spelling can equal the dialed destination.
func checkHosts(hosts []string, kind, scheme string) error {
	seen := make(map[string]string, len(hosts))
	for _, h := range hosts {
		if h == "" || strings.TrimSpace(h) != h {
			return fmt.Errorf("%w: host %q is empty or padded", ErrBadConstraint, h)
		}
		key, err := hostKey(h, kind, scheme)
		if err != nil {
			return err
		}
		if prev, ok := seen[key]; ok {
			return fmt.Errorf("%w: hosts %q and %q name the same destination", ErrBadConstraint, prev, h)
		}
		seen[key] = h
	}
	return nil
}

// hostKey checks one entry and returns the key it is deduplicated by.
func hostKey(h, kind, scheme string) (string, error) {
	if strings.HasPrefix(h, protocolPrefix) {
		in, err := protocol.Parse("", h)
		if err != nil {
			return "", fmt.Errorf("%w: protocol %q: %v", ErrBadConstraint, h, err)
		}
		canon, err := in.String()
		if err != nil || canon != h {
			return "", fmt.Errorf("%w: protocol %q is not canonical (%q)", ErrBadConstraint, h, canon)
		}
		wantKind := protocol.KindNoise
		if kind == keyfile.KindKEM {
			wantKind = protocol.KindPQNoise
		}
		if in.Kind != wantKind || in.Scheme() != scheme {
			return "", fmt.Errorf("%w: protocol %q cannot use this %s %s key", ErrBadConstraint, h, scheme, kind)
		}
		return "proto\x00" + h, nil
	}
	host, port, err := net.SplitHostPort(h)
	if err != nil || host == "" {
		return "", fmt.Errorf("%w: host %q is not host:port or a protocol string", ErrBadConstraint, h)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", fmt.Errorf("%w: host %q: port outside 1..65535", ErrBadConstraint, h)
	}
	return "host\x00" + strings.ToLower(host) + "\x00" + strconv.FormatUint(n, 10), nil
}
