package noise

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	kemschemes "github.com/katzenpost/hpqc/kem/schemes"
	nikeschemes "github.com/katzenpost/hpqc/nike/schemes"
	"github.com/katzenpost/hpqc/util"
	"github.com/katzenpost/nyquist"
	nycipher "github.com/katzenpost/nyquist/cipher"
	"github.com/katzenpost/nyquist/dh"
	nyhash "github.com/katzenpost/nyquist/hash"
	"github.com/katzenpost/nyquist/pattern"
	"golang.org/x/crypto/blake2b"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/protocol"
)

// Errors of the handshake phase.
var (
	// ErrProtocolMismatch is any handshake failure caused by the peer's
	// bytes: a different protocol instance, a different prologue (binding)
	// or a tampered message all look the same to Noise.
	ErrProtocolMismatch = errors.New("noise: protocol mismatch: the peer uses a different protocol instance or transport binding, or the message was tampered with")
	// ErrDegeneratePeerKey is a DH that produced the all-zero shared
	// secret: the peer sent a low-order (degenerate) public key. Like
	// ErrProtocolMismatch it is the peer's fault, but it is deliberately
	// not reported as one: an honest peer never sends such a key on any
	// instance or binding, so it means a malicious or broken peer, not a
	// configuration difference, and lumping it in with mismatches would
	// hide that. It is reported from WriteMessage as well as ReadMessage,
	// since the DH using a peer key may only happen when we next write.
	ErrDegeneratePeerKey = errors.New("noise: peer sent a degenerate (low-order) public key: all-zero DH output")
	// ErrPeerStatic is returned when a pinned peer static key does not
	// match the one the handshake revealed.
	ErrPeerStatic = errors.New("noise: peer static key does not match the pinned key")
	// ErrKeyMismatch is a static key whose kind or scheme is not the
	// instance's.
	ErrKeyMismatch = errors.New("noise: static key does not match the protocol instance")
	// ErrSchemeTooLarge is a KEM whose handshake messages would exceed
	// MaxMessageSize. No registered scheme does (TestAllSchemesFit); the
	// check guards against a future one.
	ErrSchemeTooLarge = errors.New("noise: scheme's handshake messages exceed MaxMessageSize")
	// ErrHandshakeState is a WriteMessage or ReadMessage out of turn or
	// after completion.
	ErrHandshakeState = errors.New("noise: handshake operation out of order or after completion")
)

// StaticKey is the local static key: an agent.NIKEBackend for kind noise
// or an agent.KEMBackend for kind pqnoise.
type StaticKey = agent.Backend

// Handshake is one side of a handshake in progress.
type Handshake struct {
	// OnPeerStatic, if set, is called once, as soon as a received message
	// reveals the peer's static public key and before this side sends
	// anything further. For the initiator of XX and pqXX that is after
	// message 2, before message 3 carries its own static key: a non-nil
	// error aborts the handshake there, so a server that fails the host
	// key check never learns who tried to connect.
	OnPeerStatic func(peerStatic []byte) error

	inst      protocol.Instance
	initiator bool
	hs        *nyquist.HandshakeState
	rec       *keyRecorder
	cipher    nycipher.Cipher
	expectRS  []byte
	rsChecked bool
	sess      *Session
}

// Session is the result of a completed handshake. Send and Recv are the
// stream-0 cipher states (the Split keys); StreamCipher derives the others.
type Session struct {
	Instance      protocol.Instance
	Initiator     bool
	HandshakeHash []byte
	PeerStatic    []byte
	Send, Recv    *CipherState

	cipher nycipher.Cipher
	// k1 is the initiator-to-responder Split key, k2 the other.
	k1, k2 []byte
}

// Initiator starts a handshake as the initiator. peerStatic, if not nil,
// pins the responder's static public key and the handshake fails with
// ErrPeerStatic if a different one is revealed. binding is the transport's
// channel-binding bytes or nil.
func Initiator(inst protocol.Instance, static StaticKey, peerStatic, binding []byte) (*Handshake, error) {
	return newHandshake(inst, static, peerStatic, binding, true, nil)
}

// Responder starts a handshake as the responder.
func Responder(inst protocol.Instance, static StaticKey, binding []byte) (*Handshake, error) {
	return newHandshake(inst, static, nil, binding, false, nil)
}

// Prologue is BLAKE2b-256(canonical protocol string) || binding.
func Prologue(inst protocol.Instance, binding []byte) ([]byte, error) {
	s, err := inst.String()
	if err != nil {
		return nil, err
	}
	h := blake2b.Sum256([]byte(s))
	return append(h[:], binding...), nil
}

func newHandshake(inst protocol.Instance, static StaticKey, peerStatic, binding []byte, initiator bool, rng io.Reader) (*Handshake, error) {
	if err := inst.Validate(); err != nil {
		return nil, err
	}
	if rng == nil {
		rng = rand.Reader
	}
	prologue, err := Prologue(inst, binding)
	if err != nil {
		return nil, err
	}
	ciph, hsh, err := primitives(inst)
	if err != nil {
		return nil, err
	}
	pat := pattern.FromString(inst.Pattern())
	if pat == nil {
		return nil, fmt.Errorf("%w: nyquist does not know pattern %q", protocol.ErrInvalid, inst.Pattern())
	}
	rec := &keyRecorder{Cipher: ciph}
	proto := &nyquist.Protocol{Pattern: pat, Cipher: rec, Hash: hsh}
	cfg := &nyquist.HandshakeConfig{Protocol: proto, Prologue: prologue, Rng: rng, IsInitiator: initiator, MaxMessageSize: MaxMessageSize}

	if static == nil {
		return nil, fmt.Errorf("%w: no static key", ErrKeyMismatch)
	}
	switch inst.Kind {
	case protocol.KindNoise:
		b, ok := static.(agent.NIKEBackend)
		scheme := nikeschemes.ByName(inst.NIKE)
		if !ok || nikeschemes.ByName(b.Scheme()) != scheme {
			return nil, fmt.Errorf("%w: instance needs a %s NIKE key, key is %s %T", ErrKeyMismatch, scheme.Name(), static.Scheme(), static)
		}
		impl := guardedDH{dh.FromNIKE(scheme)}
		kp, err := newRemoteDH(impl, b)
		if err != nil {
			return nil, err
		}
		proto.DH = impl
		cfg.DH = &nyquist.DHConfig{LocalStatic: kp}
	case protocol.KindPQNoise:
		b, ok := static.(agent.KEMBackend)
		scheme := kemschemes.ByName(inst.KEM)
		if !ok || kemschemes.ByName(b.Scheme()) != scheme {
			return nil, fmt.Errorf("%w: instance needs a %s KEM key, key is %s %T", ErrKeyMismatch, scheme.Name(), static.Scheme(), static)
		}
		if MaxKEMHandshakeMessage(scheme.PublicKeySize(), scheme.CiphertextSize()) > MaxMessageSize {
			return nil, fmt.Errorf("%w: %s public key %d + ciphertext %d bytes", ErrSchemeTooLarge, scheme.Name(), scheme.PublicKeySize(), scheme.CiphertextSize())
		}
		wrapped := &delegatingKEM{Scheme: scheme}
		kp, err := newRemoteKEM(wrapped, b)
		if err != nil {
			return nil, err
		}
		proto.KEM = wrapped
		cfg.KEM = &nyquist.KEMConfig{LocalStatic: kp}
	}

	hs, err := nyquist.NewHandshake(cfg)
	if err != nil {
		return nil, fmt.Errorf("noise: %w", err)
	}
	return &Handshake{inst: inst, initiator: initiator, hs: hs, rec: rec, cipher: ciph, expectRS: peerStatic}, nil
}

// aeadOverheadMax is the tag size of both supported ciphers.
const aeadOverheadMax = 16

// MaxKEMHandshakeMessage is the size of the largest pqXX handshake message
// with an empty payload: the third, which carries the encrypted ciphertext
// to the responder's static key (skem), the encrypted initiator static key
// (s) and the payload tag. The second (ekem, s) is one tag shorter.
func MaxKEMHandshakeMessage(pkSize, ctSize int) int {
	return ctSize + pkSize + 3*aeadOverheadMax
}

// MaxNIKEHandshakeMessage is the size of the largest XX handshake message
// with an empty payload: the second (e, encrypted s, payload tag).
func MaxNIKEHandshakeMessage(pkSize int) int {
	return 2*pkSize + 2*aeadOverheadMax
}

// primitives maps the instance's cipher and hash to nyquist's.
func primitives(inst protocol.Instance) (nycipher.Cipher, nyhash.Hash, error) {
	ciph := nycipher.FromString(inst.Cipher)
	hsh := nyhash.FromString(inst.Hash)
	if ciph == nil || hsh == nil {
		return nil, nil, fmt.Errorf("%w: nyquist does not know cipher %q or hash %q", protocol.ErrInvalid, inst.Cipher, inst.Hash)
	}
	return ciph, hsh, nil
}

// Done reports whether the handshake has completed successfully.
func (h *Handshake) Done() bool { return h.sess != nil }

// PeerStatic returns the peer's static public key once a message has
// revealed it, else nil.
func (h *Handshake) PeerStatic() []byte {
	rs, _ := h.peerStatic()
	return rs
}

func (h *Handshake) peerStatic() ([]byte, error) {
	st := h.hs.GetStatus()
	switch {
	case st.DH != nil && st.DH.RemoteStatic != nil:
		return append([]byte(nil), st.DH.RemoteStatic.Bytes()...), nil
	case st.KEM != nil && st.KEM.RemoteStatic != nil:
		return st.KEM.RemoteStatic.MarshalBinary()
	}
	return nil, nil
}

// checkPeerStatic runs the pin check and OnPeerStatic the first time the
// peer's static key is known.
func (h *Handshake) checkPeerStatic() error {
	if h.rsChecked {
		return nil
	}
	rs, err := h.peerStatic()
	if err != nil {
		return err
	}
	if rs == nil {
		return nil
	}
	h.rsChecked = true
	if h.expectRS != nil && string(h.expectRS) != string(rs) {
		return ErrPeerStatic
	}
	if h.OnPeerStatic != nil {
		if err := h.OnPeerStatic(rs); err != nil {
			return err
		}
	}
	return nil
}

// Session returns the result once Done, else nil.
func (h *Handshake) Session() *Session { return h.sess }

// WriteMessage produces the next handshake message carrying payload.
func (h *Handshake) WriteMessage(payload []byte) ([]byte, error) {
	if h.sess != nil {
		return nil, ErrHandshakeState
	}
	msg, err := h.hs.WriteMessage(nil, payload)
	switch {
	case err == nil:
		return msg, nil
	case errors.Is(err, nyquist.ErrDone):
		if err := h.finish(); err != nil {
			return nil, err
		}
		return msg, nil
	case errors.Is(err, nyquist.ErrOutOfOrder):
		return nil, ErrHandshakeState
	}
	// Writing depends on nothing the peer sent that reading has not
	// already accepted, except that a DH with a peer key read earlier may
	// only happen now and find it degenerate: any other failure here is
	// local (an oversize payload, the backend, the RNG), never a protocol
	// mismatch.
	if errors.Is(err, ErrDegeneratePeerKey) {
		return nil, ErrDegeneratePeerKey
	}
	var be *backendError
	if errors.As(err, &be) {
		return nil, be
	}
	return nil, fmt.Errorf("noise: writing handshake message: %w", err)
}

// ReadMessage consumes the peer's next handshake message and returns its
// payload.
func (h *Handshake) ReadMessage(msg []byte) ([]byte, error) {
	if h.sess != nil {
		return nil, ErrHandshakeState
	}
	payload, err := h.hs.ReadMessage(nil, msg)
	switch {
	case err == nil:
		if err := h.checkPeerStatic(); err != nil {
			return nil, err
		}
		return payload, nil
	case errors.Is(err, nyquist.ErrDone):
		if err := h.checkPeerStatic(); err != nil {
			return nil, err
		}
		if err := h.finish(); err != nil {
			return nil, err
		}
		return payload, nil
	case errors.Is(err, nyquist.ErrOutOfOrder):
		return nil, ErrHandshakeState
	}
	return nil, h.classify(err)
}

// classify maps a nyquist failure: our own backend's error stays what it
// is; a degenerate peer key is ErrDegeneratePeerKey; anything else the
// peer's bytes caused is a protocol mismatch.
func (h *Handshake) classify(err error) error {
	if errors.Is(err, ErrDegeneratePeerKey) {
		return ErrDegeneratePeerKey
	}
	var be *backendError
	if errors.As(err, &be) {
		return be
	}
	return fmt.Errorf("%w (%v)", ErrProtocolMismatch, err)
}

// finish extracts the Split keys the keyRecorder captured, builds the
// Session and wipes nyquist's copies.
func (h *Handshake) finish() error {
	st := h.hs.GetStatus()
	k1, k2, err := h.rec.splitKeys()
	if err == nil && len(st.CipherStates) == 2 {
		err = verifySplitKeys(h.cipher, st.CipherStates[0], st.CipherStates[1], k1, k2)
	} else if err == nil {
		err = errSplitKeyMismatch
	}
	for _, cs := range st.CipherStates {
		if cs != nil {
			cs.Reset()
		}
	}
	if err != nil {
		util.ExplicitBzero(k1)
		util.ExplicitBzero(k2)
		return err
	}
	var rs []byte
	switch {
	case st.DH != nil && st.DH.RemoteStatic != nil:
		rs = append([]byte(nil), st.DH.RemoteStatic.Bytes()...)
	case st.KEM != nil && st.KEM.RemoteStatic != nil:
		if rs, err = st.KEM.RemoteStatic.MarshalBinary(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: handshake completed without a peer static key", ErrProtocolMismatch)
	}
	if h.expectRS != nil && string(h.expectRS) != string(rs) {
		util.ExplicitBzero(k1)
		util.ExplicitBzero(k2)
		return ErrPeerStatic
	}
	s := &Session{
		Instance:      h.inst,
		Initiator:     h.initiator,
		HandshakeHash: append([]byte(nil), st.HandshakeHash...),
		PeerStatic:    rs,
		cipher:        h.cipher,
		k1:            k1,
		k2:            k2,
	}
	if s.Send, err = StreamCipher(s, ControlStreamID, Send); err != nil {
		return err
	}
	if s.Recv, err = StreamCipher(s, ControlStreamID, Recv); err != nil {
		return err
	}
	h.sess = s
	return nil
}

// Run drives the handshake to completion over rw, framing every message
// with a u32be length. payloads[i] is this side's i-th message payload
// (missing entries are empty); the peer's payloads come back in order.
func Run(h *Handshake, rw io.ReadWriter, payloads [][]byte) (*Session, [][]byte, error) {
	var got [][]byte
	writing := h.initiator
	for i := 0; !h.Done(); {
		if writing {
			var p []byte
			if i < len(payloads) {
				p = payloads[i]
			}
			i++
			msg, err := h.WriteMessage(p)
			if err != nil {
				return nil, nil, err
			}
			if err := WriteRecord(rw, msg); err != nil {
				return nil, nil, err
			}
		} else {
			msg, err := ReadRecord(rw)
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					// Before any application byte, a peer that hangs up
					// is one that rejected our handshake message.
					return nil, nil, fmt.Errorf("%w (peer closed the connection during the handshake)", ErrProtocolMismatch)
				}
				return nil, nil, err
			}
			p, err := h.ReadMessage(msg)
			if err != nil {
				return nil, nil, err
			}
			got = append(got, p)
		}
		writing = !writing
	}
	return h.Session(), got, nil
}

// WriteRecord writes a u32be length prefix and msg in one Write.
func WriteRecord(w io.Writer, msg []byte) error {
	if len(msg) > MaxMessageSize {
		return ErrMessageSize
	}
	buf := make([]byte, LengthPrefixSize+len(msg))
	binary.BigEndian.PutUint32(buf, uint32(len(msg)))
	copy(buf[LengthPrefixSize:], msg)
	_, err := w.Write(buf)
	return err
}

// ReadRecord reads one u32be-length-prefixed record. A length above
// MaxMessageSize is rejected before anything is allocated.
func ReadRecord(r io.Reader) ([]byte, error) {
	var hdr [LengthPrefixSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxMessageSize {
		return nil, fmt.Errorf("%w: record length %d", ErrMessageSize, n)
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

// Reset wipes the session's keys.
func (s *Session) Reset() {
	if s.Send != nil {
		s.Send.Reset()
	}
	if s.Recv != nil {
		s.Recv.Reset()
	}
	util.ExplicitBzero(s.k1)
	util.ExplicitBzero(s.k2)
	s.k1, s.k2 = nil, nil
}
