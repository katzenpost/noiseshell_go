package socks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"

	"golang.org/x/net/proxy"

	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/tcp"
)

// Errors of the socks transport.
var (
	// ErrProxy is a missing or malformed Options.Proxy.
	ErrProxy = errors.New("socks: proxy must be socks5://host:port")
	// ErrNoListener is returned by Listen: the server side is tcp.
	ErrNoListener = errors.New("socks: cannot listen; use the tcp transport behind the proxy")
)

// Transport dials through one SOCKS5 proxy.
type Transport struct {
	dialer proxy.ContextDialer
	proxy  string
}

var _ transport.Transport = (*Transport)(nil)

// New is the registered constructor; Options.Proxy is required.
func New(opts transport.Options) (transport.Transport, error) {
	if opts.Proxy == "" {
		return nil, ErrProxy
	}
	u, err := url.Parse(opts.Proxy)
	if err != nil || u.Scheme != ProxyScheme || u.Host == "" || u.Path != "" {
		return nil, fmt.Errorf("%w: got %q", ErrProxy, opts.Proxy)
	}
	var auth *proxy.Auth
	if u.User != nil {
		pw, _ := u.User.Password()
		auth = &proxy.Auth{User: u.User.Username(), Password: pw}
	}
	d, err := proxy.SOCKS5(networkTCP, u.Host, auth, proxy.Direct)
	if err != nil {
		return nil, fmt.Errorf("socks: %w", err)
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("socks: proxy dialer lacks DialContext")
	}
	return &Transport{dialer: cd, proxy: u.Host}, nil
}

// Dial implements transport.Dialer. addr is "host:port"; the host name is
// passed to the proxy unresolved.
func (t *Transport) Dial(ctx context.Context, addr string) (transport.Conn, error) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, fmt.Errorf("socks: destination: %w", err)
	}
	c, err := t.dialer.DialContext(ctx, networkTCP, addr)
	if err != nil {
		return nil, fmt.Errorf("socks: via %s: %w", t.proxy, err)
	}
	return tcp.NewStream(c, transport.Caps{RTTHint: RTTHint}), nil
}

// Listen implements transport.Transport by refusing.
func (t *Transport) Listen(context.Context, string) (transport.Listener, error) {
	return nil, ErrNoListener
}

// Bind implements transport.Transport by refusing.
func (t *Transport) Bind(context.Context, string) (*os.File, error) {
	return nil, ErrNoListener
}

// ListenFile implements transport.Transport by refusing.
func (t *Transport) ListenFile(f *os.File) (transport.Listener, error) {
	f.Close()
	return nil, ErrNoListener
}
