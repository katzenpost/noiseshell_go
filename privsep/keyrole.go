package privsep

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/privsep/ipc"
	"github.com/katzenpost/noiseshell_go/sandbox"
)

// RunKey is the key role: it holds the host static private key and answers
// DH and Decapsulate requests from the transport, and nothing else. It
// reads the key from the inherited descriptor, drops into the sandbox,
// reports the confinement it observes to the broker once, and serves until
// the transport closes (PLAN section 4).
func RunKey(log *slog.Logger) error {
	keyFile := os.NewFile(uintptr(extraFileBase+fdKeyHostKey), "host-key")
	ipcFile := os.NewFile(uintptr(extraFileBase+fdKeyIPC), "key-ipc")
	statusFile := os.NewFile(uintptr(extraFileBase+fdKeyStatus), "key-status")
	if keyFile == nil || ipcFile == nil || statusFile == nil {
		return fmt.Errorf("privsep: key role started without its endowment (run through the broker, not directly)")
	}
	backend, err := loadKeyBackend(keyFile)
	keyFile.Close()
	if err != nil {
		return err
	}
	conn, err := ipc.New(ipcFile)
	if err != nil {
		return err
	}
	defer conn.Close()
	ks := &keyServer{backend: backend}
	ipcFD, err := conn.RawFD()
	if err != nil {
		return err
	}
	statusConn, err := ipc.New(statusFile)
	if err != nil {
		return err
	}
	statusFD, err := statusConn.RawFD()
	if err != nil {
		return err
	}
	st, err := sandbox.Restrict(RoleKey, sandbox.Descriptors{
		WriteOnly: []uintptr{os.Stderr.Fd()},
		ReadWrite: []uintptr{ipcFD, statusFD},
	}, log)
	if err != nil {
		return err
	}
	// The report is the status socket's only message; closing it leaves
	// the key role talking to the transport alone.
	err = statusConn.Send(tSandboxStatus, statusOf(RoleKey, st))
	statusConn.Close()
	if err != nil {
		return fmt.Errorf("privsep: sandbox status: %w", err)
	}
	return ipc.Serve(conn, ks.table(), log)
}

// loadKeyBackend reads and decrypts the host key from an open descriptor,
// so the broker hands the file over without parsing it.
func loadKeyBackend(f *os.File) (agent.Backend, error) {
	b, err := readAll(f)
	if err != nil {
		return nil, fmt.Errorf("privsep: read host key: %w", err)
	}
	kf, err := keyfile.Decode(b)
	if err != nil {
		return nil, err
	}
	k, err := keyfile.Decrypt(kf, nil)
	if err != nil {
		return nil, fmt.Errorf("privsep: host key: %w (host keys must have an empty passphrase)", err)
	}
	return agent.SoftKey(k)
}

// keyServer answers static operations for one host key.
type keyServer struct {
	backend agent.Backend
}

func (k *keyServer) table() ipc.Table {
	return ipc.Table{
		tKeyInfo:  &ipc.Entry{Flags: ipc.Permit, Handler: k.info},
		tKeyDH:    &ipc.Entry{Flags: ipc.Permit, Handler: k.dh},
		tKeyDecap: &ipc.Entry{Flags: ipc.Permit, Handler: k.decap},
	}
}

func (k *keyServer) info(c *ipc.Conn, _ []byte, _ *os.File) error {
	kind := keyfile.KindNIKE
	if _, ok := k.backend.(agent.KEMBackend); ok {
		kind = keyfile.KindKEM
	}
	return c.Send(tKeyInfoReply, KeyInfoReply{Scheme: k.backend.Scheme(), Public: k.backend.Public(), Kind: kind})
}

// dh validates the peer public key's length (a wrong length is a transport
// bug, not client input, so it is a fatal protocol violation) and then
// performs the agreement, reporting a crypto failure as a non-fatal result.
func (k *keyServer) dh(c *ipc.Conn, body []byte, _ *os.File) error {
	b, ok := k.backend.(agent.NIKEBackend)
	if !ok {
		return fmt.Errorf("DH request for a KEM host key")
	}
	var req KeyDH
	if err := ipc.Decode(body, &req); err != nil {
		return err
	}
	if len(req.Peer) != len(k.backend.Public()) {
		return fmt.Errorf("DH peer public key is %d bytes, want %d", len(req.Peer), len(k.backend.Public()))
	}
	secret, err := b.DH(req.Peer)
	return c.Send(tKeyResult, result(secret, err))
}

// decap validates the ciphertext length (fatal on a wrong length) and
// decapsulates, reporting a crypto failure as a non-fatal result.
func (k *keyServer) decap(c *ipc.Conn, body []byte, _ *os.File) error {
	b, ok := k.backend.(agent.KEMBackend)
	if !ok {
		return fmt.Errorf("Decapsulate request for a NIKE host key")
	}
	var req KeyDecap
	if err := ipc.Decode(body, &req); err != nil {
		return err
	}
	if n := decapSize(k.backend); n > 0 && len(req.Ciphertext) != n {
		return fmt.Errorf("decapsulate ciphertext is %d bytes, want %d", len(req.Ciphertext), n)
	}
	secret, err := b.Decapsulate(req.Ciphertext)
	return c.Send(tKeyResult, result(secret, err))
}

func result(secret []byte, err error) KeyResult {
	if err != nil {
		return KeyResult{OK: false, Err: err.Error()}
	}
	return KeyResult{Secret: secret, OK: true}
}
