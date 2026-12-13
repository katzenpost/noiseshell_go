//go:build pigeonhole

package pigeonhole

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	logging "gopkg.in/op/go-logging.v1"

	kpconfig "github.com/katzenpost/katzenpost/client/config"
	"github.com/katzenpost/katzenpost/client/thin"
	thintransport "github.com/katzenpost/katzenpost/client/thin/transport"
	"github.com/katzenpost/katzenpost/pigeonservice/common"
)

// Address prefixes of a kpclientd address; a bare path is a unix socket.
const (
	addrPrefixUnix = "unix:"
	addrPrefixTCP  = "tcp:"
)

// dialConfig is the thin client's dial configuration for address (a unix
// socket path, "unix:path" or "tcp:host:port").
func dialConfig(address string) *thin.Config {
	switch {
	case strings.HasPrefix(address, addrPrefixTCP):
		return &thin.Config{Dial: &thintransport.DialConfig{Tcp: &thintransport.TcpDialConfig{Address: strings.TrimPrefix(address, addrPrefixTCP)}}}
	default:
		return &thin.Config{Dial: &thintransport.DialConfig{Unix: &thintransport.UnixDialConfig{Address: strings.TrimPrefix(address, addrPrefixUnix)}}}
	}
}

// dialTimeout bounds dialThin: DialTimeout, shorter in tests.
var dialTimeout = DialTimeout

// pkiPollInterval is how often dialThin looks for the daemon's first PKI
// document.
const pkiPollInterval = 50 * time.Millisecond

// dialThin connects a thin client to kpclientd at address and returns the
// Pigeonhole the framework runs over (katzenpost's
// common.NewThinPigeonhole) with a close function. The thin client's Dial
// takes no context, so the timeout is enforced by closing the client. It
// returns only once the client holds a PKI document: the framework lists
// routers and directories from it, and katzenpost's thin.GetServices
// panics without one.
func dialThin(address string) (common.Pigeonhole, func() error, error) {
	c := thin.NewThinClient(dialConfig(address), &kpconfig.Logging{Disable: true, Level: "ERROR"})
	done := make(chan error, 1)
	go func() { done <- c.Dial() }()
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	select {
	case err := <-done:
		if err != nil {
			c.Close()
			return nil, nil, fmt.Errorf("pigeonhole: kpclientd at %s: %w", address, err)
		}
	case <-ctx.Done():
		c.Close()
		<-done
		return nil, nil, fmt.Errorf("pigeonhole: kpclientd at %s: %w", address, ctx.Err())
	}
	if g := c.GetPigeonholeGeometry(); g == nil || g.MaxPlaintextPayloadLength <= flagsSize {
		c.Close()
		return nil, nil, fmt.Errorf("pigeonhole: kpclientd at %s: unusable box geometry %+v", address, g)
	}
	for c.PKIDocument() == nil {
		select {
		case <-ctx.Done():
			c.Close()
			return nil, nil, fmt.Errorf("pigeonhole: kpclientd at %s holds no PKI document (is it connected to the mixnet?): %w", address, ctx.Err())
		case <-time.After(pkiPollInterval):
		}
	}
	return common.NewThinPigeonhole(c), c.Close, nil
}

// slogBackend forwards the framework's go-logging records to slog's
// default logger, so its warnings land with noiseshd's own log lines.
type slogBackend struct{}

func (slogBackend) Log(level logging.Level, _ int, r *logging.Record) error {
	var l slog.Level
	switch level {
	case logging.CRITICAL, logging.ERROR:
		l = slog.LevelError
	case logging.WARNING:
		l = slog.LevelWarn
	case logging.NOTICE, logging.INFO:
		l = slog.LevelInfo
	default:
		l = slog.LevelDebug
	}
	slog.Default().Log(context.Background(), l, r.Message(), "module", r.Module)
	return nil
}

// newLogger is the framework's logger: its notices and worse, through
// slog. It changes no go-logging global.
func newLogger() *logging.Logger {
	b := logging.AddModuleLevel(slogBackend{})
	b.SetLevel(logging.NOTICE, "")
	l := logging.MustGetLogger(logModule)
	l.SetBackend(b)
	return l
}
