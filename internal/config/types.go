package config

import (
	"errors"
	"fmt"

	"github.com/katzenpost/noiseshell_go/internal/protocol"
)

// Client is config.toml.
type Client struct {
	Defaults Defaults `toml:"defaults"`
	Hosts    []Host   `toml:"host"`
}

// Defaults applies to every host entry that does not override it.
type Defaults struct {
	// Protocol names a protocol file by its "name" field.
	Protocol string `toml:"protocol"`
	// Agent asks noisesh-agent for static key operations.
	Agent bool `toml:"agent"`
}

// Host is one [[host]] entry.
type Host struct {
	Name     string `toml:"name"`
	Address  string `toml:"address"`
	User     string `toml:"user,omitempty"`
	Identity string `toml:"identity,omitempty"`
	// Transport is a registered transport name; empty means the default.
	Transport string `toml:"transport,omitempty"`
	Protocol  string `toml:"protocol,omitempty"`
	// Proxy is the SOCKS5 proxy URL for the socks transport.
	Proxy string `toml:"proxy,omitempty"`
}

// Server is noiseshd.toml.
type Server struct {
	Listeners []Listener `toml:"listener"`
}

// Listener is one [[listener]] entry; a server may run several, each with
// its own protocol instance, so an operator can migrate without a flag day.
type Listener struct {
	Transport string `toml:"transport"`
	// Listen is "tcp:host:port", "unix:/path" or, for quic, "host:port".
	Listen   string `toml:"listen"`
	Protocol string `toml:"protocol"`
}

// ProtocolFile is one protocols/*.toml file.
type ProtocolFile struct {
	Protocol protocol.Instance `toml:"protocol"`
}

// ErrNoListener is returned when a server config has no usable listener
// (PLAN D5: the server never falls back to the default port).
var ErrNoListener = errors.New("config: no [[listener]] with a listen address; refusing to guess")

// Validate enforces D5.
func (s *Server) Validate() error {
	if len(s.Listeners) == 0 {
		return ErrNoListener
	}
	for i, l := range s.Listeners {
		if l.Listen == "" {
			return fmt.Errorf("%w (listener %d)", ErrNoListener, i+1)
		}
	}
	return nil
}

// Host returns the [[host]] entry with the given name, or nil.
func (c *Client) Host(name string) *Host {
	for i := range c.Hosts {
		if c.Hosts[i].Name == name {
			return &c.Hosts[i]
		}
	}
	return nil
}
