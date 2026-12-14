package privsep

import (
	"time"

	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/privsep/ipc"
	"github.com/katzenpost/noiseshell_go/protocol"
)

// IPC message types between the role processes (PLAN section 4). The
// broker serves authorizations to the transport and sends it one Config
// first; the key serves static operations to the transport.
const (
	// Broker and transport.
	tConfig      ipc.Type = 1 // broker -> transport, once, before serving
	tAuthorize   ipc.Type = 2 // transport -> broker request
	tAuthorizeOK ipc.Type = 3 // broker -> transport reply, carries a socketpair fd
	tAuthorizeNo ipc.Type = 4 // broker -> transport reply, refused

	// Key or transport to broker, once, right after the role restricts
	// itself: its SandboxStatus. The broker permits nothing else from the
	// transport until it has accepted that report.
	tSandboxStatus ipc.Type = 5

	// Transport and key.
	tKeyInfo      ipc.Type = 10 // transport -> key request
	tKeyInfoReply ipc.Type = 11
	tKeyDH        ipc.Type = 12 // transport -> key request (NIKE)
	tKeyDecap     ipc.Type = 13 // transport -> key request (KEM)
	tKeyResult    ipc.Type = 14 // key -> transport reply for DH and Decapsulate
)

// Config is the broker's one message to the transport: the host key's
// identity (so the transport can build the delegating static key) and the
// listeners it was handed, each naming the ExtraFiles index of its socket.
type Config struct {
	Scheme    string         `cbor:"0,keyasint"`
	Public    []byte         `cbor:"1,keyasint"`
	Kind      string         `cbor:"2,keyasint"`
	Listeners []ListenerSpec `cbor:"3,keyasint"`
}

// ListenerSpec describes one listener: an inherited socket, or (FD NoFD)
// one the transport role opens itself from Listen and the options.
type ListenerSpec struct {
	// FD is the inherited descriptor number of the listening socket, or
	// NoFD for a transport without one (pigeonhole).
	FD        int               `cbor:"0,keyasint"`
	Transport string            `cbor:"1,keyasint"`
	Protocol  protocol.Instance `cbor:"2,keyasint"`
	// Framed is true for a multiplexed transport (quic): the relay to the
	// session frames streams; false is a plain byte relay.
	Framed bool `cbor:"3,keyasint"`
	// Listen, Daemon and StateDir are the config entry's, for a listener
	// the transport role opens itself.
	Listen   string `cbor:"4,keyasint,omitempty"`
	Daemon   string `cbor:"5,keyasint,omitempty"`
	StateDir string `cbor:"6,keyasint,omitempty"`
	// IdleTimeout is the config entry's idle_timeout, zero for the
	// transport's default.
	IdleTimeout time.Duration `cbor:"7,keyasint,omitempty"`
}

// NoFD is ListenerSpec.FD when the transport role listens itself.
const NoFD = -1

// Authorize is the transport's question to the broker after a handshake.
type Authorize struct {
	User   string `cbor:"0,keyasint"`
	Scheme string `cbor:"1,keyasint"`
	Key    []byte `cbor:"2,keyasint"`
}

// KeyInfoReply is the host key's identity.
type KeyInfoReply struct {
	Scheme string `cbor:"0,keyasint"`
	Public []byte `cbor:"1,keyasint"`
	Kind   string `cbor:"2,keyasint"`
}

// KeyDH asks for a NIKE agreement with the static key and the given peer
// public key.
type KeyDH struct {
	Peer []byte `cbor:"0,keyasint"`
}

// KeyDecap asks for a KEM decapsulation of the given ciphertext.
type KeyDecap struct {
	Ciphertext []byte `cbor:"0,keyasint"`
}

// KeyResult carries a static operation's output. OK is false (with Err for
// the log) when the operation failed on valid-sized input, for example a
// low-order peer point: that is one client's bad handshake, not a reason
// to tear the shared key process down.
type KeyResult struct {
	Secret []byte `cbor:"0,keyasint"`
	OK     bool   `cbor:"1,keyasint"`
	Err    string `cbor:"2,keyasint,omitempty"`
}

// Handoff is the transport's first bytes to a session over their
// socketpair, before the relay: the session's cipher material and the
// transport characteristics the multiplexer needs. The keys travel here,
// directly between the two unprivileged processes, never through the
// broker (PLAN section 4 step 4).
type Handoff struct {
	Material noise.Material `cbor:"0,keyasint"`
	RTTHint  int64          `cbor:"1,keyasint"`
	Framed   bool           `cbor:"2,keyasint"`
}

// SandboxStatus is each sandboxed role's report of its own confinement,
// sent once to the broker right after the role restricts itself and
// before it serves anything. Mode is full, partial or none (the
// sandbox.Mode values); Partial is the code an operator acknowledges for a
// partial mode.
type SandboxStatus struct {
	Role      string `cbor:"0,keyasint"`
	Mechanism string `cbor:"1,keyasint"`
	Mode      string `cbor:"2,keyasint"`
	Reason    string `cbor:"3,keyasint"`
	Partial   string `cbor:"4,keyasint,omitempty"`
}
