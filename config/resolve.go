package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ErrProtocolName is a protocol name that is not a plain file name.
var ErrProtocolName = errors.New("config: protocol name must not contain a path separator")

// LoadProtocolNamed reads <dir>/<name>.toml. The instance's Name is set to
// name when the file leaves it empty.
func LoadProtocolNamed(dir, name string) (*ProtocolFile, error) {
	if name == "" || name != filepath.Base(name) || strings.ContainsAny(name, `/\`) {
		return nil, fmt.Errorf("%w: %q", ErrProtocolName, name)
	}
	f, err := os.Open(filepath.Join(dir, name+ProtocolFileSuffix))
	if err != nil {
		return nil, fmt.Errorf("config: protocol %q: %w", name, err)
	}
	defer f.Close()
	p, err := DecodeProtocol(f)
	if err != nil {
		return nil, err
	}
	if p.Protocol.Name == "" {
		p.Protocol.Name = name
	}
	return p, nil
}

// Resolve maps a command-line destination to a Host: the [[host]] entry
// with that name, with port (from -p, 0 for none) replacing the entry's
// port; otherwise a literal host or host:port with the defaults'
// protocol and DefaultPort when none is given.
func (c *Client) Resolve(name string, port int) Host {
	if h := c.Host(name); h != nil {
		out := *h
		if port != 0 {
			if host, _, err := net.SplitHostPort(h.Address); err == nil {
				out.Address = net.JoinHostPort(host, strconv.Itoa(port))
			}
		}
		if out.Protocol == "" {
			out.Protocol = c.Defaults.Protocol
		}
		return out
	}
	out := Host{Name: name, Protocol: c.Defaults.Protocol}
	host, p, err := net.SplitHostPort(name)
	switch {
	case err == nil && port == 0:
		out.Address = net.JoinHostPort(host, p)
	case err == nil:
		out.Address = net.JoinHostPort(host, strconv.Itoa(port))
	case port != 0:
		out.Address = net.JoinHostPort(name, strconv.Itoa(port))
	default:
		out.Address = net.JoinHostPort(name, strconv.Itoa(DefaultPort))
	}
	return out
}

// LoadProtocolFile reads the protocol file at path (a [[listener]]'s
// protocol). The instance's Name is the file's base name without
// ProtocolFileSuffix when the file leaves it empty.
func LoadProtocolFile(path string) (*ProtocolFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: protocol file: %w", err)
	}
	defer f.Close()
	p, err := DecodeProtocol(f)
	if err != nil {
		return nil, fmt.Errorf("config: protocol file %s: %w", path, err)
	}
	if p.Protocol.Name == "" {
		p.Protocol.Name = strings.TrimSuffix(filepath.Base(path), ProtocolFileSuffix)
	}
	return p, nil
}
