package privsep

import (
	"context"
	"log/slog"

	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/transport"
)

// Transport is the transport role for one listener: it runs the Noise
// handshake on every accepted connection with the Key and asks the Broker
// (an Authorizer) whether the client may log in. In phase 3 it is the
// sandboxed process that owns the socket and never sees a file.
type Transport struct {
	Protocol   protocol.Instance
	Key        *Key
	Authorizer conn.Authorizer
	Log        *slog.Logger
}

// Handle turns an accepted transport connection into an authenticated
// connection, or closes it.
func (t *Transport) Handle(ctx context.Context, tconn transport.Conn) (*conn.Server, error) {
	return conn.Accept(ctx, tconn, conn.AcceptOptions{
		Protocol:   t.Protocol,
		Static:     t.Key.Static(),
		Authorizer: t.Authorizer,
		Log:        t.Log,
	})
}
