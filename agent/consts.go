package agent

import "time"

const (
	// SocketName is the agent socket file inside the runtime directory.
	SocketName = "agent.sock"
	// EnvAuthSock overrides the agent socket path for the client, as
	// SSH_AUTH_SOCK does for ssh.
	EnvAuthSock = "NOISESH_AUTH_SOCK"
	// EnvAgentPID is the daemonised agent's pid, as SSH_AGENT_PID is for
	// ssh-agent; noisesh-agent -k signals it.
	EnvAgentPID = "NOISESH_AGENT_PID"
	// MasterSocketPrefix prefixes the connection-master sockets noisesh
	// creates in the runtime directory; the rest is a hash of
	// (host, port, user, protocol).
	MasterSocketPrefix = "master-"

	// BackendSoftKey is the only MVP key backend.
	BackendSoftKey = "softkey"

	// MaxMessage bounds one agent request or response. A request carries
	// at most one public key (Binding.PeerStatic, 1357856 bytes for
	// mceliece8192128-X25519); a list reply carries every stored public
	// key, so the bound leaves room for about twenty Classic McEliece
	// identities. The socket is owner-only.
	MaxMessage = 32 << 20
	// SocketMode is the agent socket's permission bits: owner only.
	SocketMode = 0o600
	// MaxConns bounds the client connections served at once. Each may
	// hold up to MaxMessage of request in memory, so the cap bounds what
	// a flood of connections (necessarily from our own uid, which every
	// connection is checked for) can pin. A client past it is closed
	// unanswered.
	MaxConns = 32
	// readChunk is the first buffer a message body is read into; it
	// doubles as bytes arrive, up to the announced length.
	readChunk = 64 << 10

	// Operation codes on the wire.
	opList      uint8 = 1
	opAdd       uint8 = 2
	opRemove    uint8 = 3
	opRemoveAll uint8 = 4
	opLock      uint8 = 5
	opUnlock    uint8 = 6
	opDH        uint8 = 7
	opDecap     uint8 = 8

	// ConfirmPrompt is shown on the controlling terminal for a --confirm
	// key: the destination, the key fingerprint and the operation.
	ConfirmPrompt = "noisesh-agent: allow use of key %s for %s (%s)? (yes/no) "
	// confirmYes is the only accepted affirmative answer.
	confirmYes = "yes"
	// ConfirmExpired follows a prompt whose answer no longer counts.
	ConfirmExpired = "\n(no answer in time: refused)\n"
	// ttyPath is where a confirm prompt goes.
	ttyPath = "/dev/tty"

	// ReapInterval is how often the store removes expired identities even
	// when idle.
	ReapInterval = 30 * time.Second
	// ConfirmTimeout bounds a confirm prompt: unanswered for this long,
	// the operation fails with ErrConfirm, so a stalled prompt cannot hold
	// the request (or the client's handshake) open forever.
	ConfirmTimeout = 30 * time.Second
	// UnlockBackoffStep and MaxUnlockFailures are ssh-agent's unlock
	// backoff: the nth failed unlock since the last good one is answered
	// after n steps, n capped at MaxUnlockFailures (10 seconds).
	UnlockBackoffStep = 100 * time.Millisecond
	MaxUnlockFailures = 100
	// dialTimeout bounds a client's connect to the agent.
	dialTimeout = 2 * time.Second

	// kindKEM mirrors keyfile.KindKEM; the client only needs to tell a
	// NIKE identity from a KEM one.
	kindKEM = "kem"
)
