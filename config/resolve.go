package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// ErrProtocolName is a protocol name that cannot be a protocol file's
// name: empty, with a path separator, or the name of one of the noisesh
// home directory's own files.
var ErrProtocolName = errors.New("config: protocol name must be a plain name other than config, known_hosts or authorized")

// reservedProtocolNames are the home directory's own TOML files, which
// protocol files sit beside.
var reservedProtocolNames = []string{
	strings.TrimSuffix(ClientConfigFile, ProtocolFileSuffix),
	strings.TrimSuffix(KnownHostsFile, ProtocolFileSuffix),
	strings.TrimSuffix(AuthorizedFile, ProtocolFileSuffix),
}

// ProtocolPath is the file of the protocol called name: <dir>/<name>.toml,
// directly in the noisesh home directory.
func ProtocolPath(dir, name string) (string, error) {
	if name == "" || name != filepath.Base(name) || strings.ContainsAny(name, `/\`) || slices.Contains(reservedProtocolNames, name) {
		return "", fmt.Errorf("%w: %q", ErrProtocolName, name)
	}
	return filepath.Join(dir, name+ProtocolFileSuffix), nil
}

// LoadProtocolNamed reads <dir>/<name>.toml. The instance's Name is set to
// name when the file leaves it empty.
func LoadProtocolNamed(dir, name string) (*ProtocolFile, error) {
	path, err := ProtocolPath(dir, name)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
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
