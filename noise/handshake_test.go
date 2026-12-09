package noise

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/protocol"
)

var (
	pqInst = protocol.Instance{Name: "pq", Kind: protocol.KindPQNoise, KEM: "MLKEM768-X25519", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}
	xxInst = protocol.Instance{Name: "xx", Kind: protocol.KindNoise, NIKE: "x25519", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}
)

func staticFor(t *testing.T, inst protocol.Instance) StaticKey {
	t.Helper()
	kind, scheme := keyfile.KindKEM, inst.KEM
	if inst.Kind == protocol.KindNoise {
		kind, scheme = keyfile.KindNIKE, inst.NIKE
	}
	k, err := keyfile.Generate(kind, scheme, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := agent.SoftKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// runPair drives both sides over net.Pipe and returns both sessions.
func runPair(t *testing.T, ini, res *Handshake) (*Session, *Session, error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	type result struct {
		s   *Session
		err error
	}
	ch := make(chan result, 1)
	go func() {
		defer b.Close()
		s, _, err := Run(res, b, nil)
		ch <- result{s, err}
	}()
	si, _, errI := Run(ini, a, nil)
	a.Close()
	r := <-ch
	if errI != nil {
		return nil, nil, errI
	}
	return si, r.s, r.err
}

func TestHandshakeAndTransport(t *testing.T) {
	for _, inst := range []protocol.Instance{xxInst, pqInst,
		{Kind: protocol.KindNoise, NIKE: "x448", Cipher: protocol.CipherAESGCM, Hash: protocol.HashSHA256},
		{Kind: protocol.KindPQNoise, KEM: "MLKEM1024-X448", Cipher: protocol.CipherAESGCM, Hash: protocol.HashSHA512},
		{Kind: protocol.KindNoise, NIKE: "x25519", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2s},
	} {
		name, _ := inst.String()
		t.Run(name, func(t *testing.T) {
			cs, ss := staticFor(t, inst), staticFor(t, inst)
			binding := []byte("binding")
			ini, err := Initiator(inst, cs, nil, binding)
			if err != nil {
				t.Fatal(err)
			}
			res, err := Responder(inst, ss, binding)
			if err != nil {
				t.Fatal(err)
			}
			si, sr, err := runPair(t, ini, res)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(si.HandshakeHash, sr.HandshakeHash) || len(si.HandshakeHash) == 0 {
				t.Fatal("handshake hashes differ")
			}
			if !bytes.Equal(si.PeerStatic, ss.Public()) || !bytes.Equal(sr.PeerStatic, cs.Public()) {
				t.Fatal("peer statics not learned")
			}
			if !si.Initiator || sr.Initiator {
				t.Fatal("roles")
			}
			// Encrypt both ways, several records, with associated data.
			for i := 0; i < 3; i++ {
				msg := []byte(strings.Repeat("hello", i+1))
				ct, err := si.Send.Encrypt(nil, []byte("ad"), msg)
				if err != nil {
					t.Fatal(err)
				}
				pt, err := sr.Recv.Decrypt(nil, []byte("ad"), ct)
				if err != nil || !bytes.Equal(pt, msg) {
					t.Fatalf("i->r: %v %q", err, pt)
				}
				ct, _ = sr.Send.Encrypt(nil, nil, msg)
				pt, err = si.Recv.Decrypt(nil, nil, ct)
				if err != nil || !bytes.Equal(pt, msg) {
					t.Fatalf("r->i: %v %q", err, pt)
				}
			}
			// Wrong ad fails, and does not advance the nonce.
			ct, _ := si.Send.Encrypt(nil, nil, []byte("x"))
			if _, err := sr.Recv.Decrypt(nil, []byte("bad"), ct); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("want ErrDecrypt, got %v", err)
			}
			if pt, err := sr.Recv.Decrypt(nil, nil, ct); err != nil || string(pt) != "x" {
				t.Fatalf("nonce advanced on failure: %v", err)
			}
			// Rekey both ends of one direction.
			if err := si.Send.Rekey(); err != nil {
				t.Fatal(err)
			}
			if err := sr.Recv.Rekey(); err != nil {
				t.Fatal(err)
			}
			ct, _ = si.Send.Encrypt(nil, nil, []byte("after rekey"))
			if pt, err := sr.Recv.Decrypt(nil, nil, ct); err != nil || string(pt) != "after rekey" {
				t.Fatalf("rekey: %v", err)
			}
		})
	}
}

func TestPinnedPeerStatic(t *testing.T) {
	cs, ss, other := staticFor(t, xxInst), staticFor(t, xxInst), staticFor(t, xxInst)
	ini, _ := Initiator(xxInst, cs, ss.Public(), nil)
	res, _ := Responder(xxInst, ss, nil)
	if _, _, err := runPair(t, ini, res); err != nil {
		t.Fatal(err)
	}
	ini, _ = Initiator(xxInst, cs, other.Public(), nil)
	res, _ = Responder(xxInst, ss, nil)
	if _, _, err := runPair(t, ini, res); !errors.Is(err, ErrPeerStatic) {
		t.Fatalf("want ErrPeerStatic, got %v", err)
	}
}

func TestMismatchFailsCleanly(t *testing.T) {
	cases := []struct {
		name   string
		i, r   protocol.Instance
		bi, br []byte
	}{
		{"kem vs nike", pqInst, xxInst, nil, nil},
		{"nike vs kem", xxInst, pqInst, nil, nil},
		{"different hash", xxInst, protocol.Instance{Kind: protocol.KindNoise, NIKE: "x25519", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashSHA256}, nil, nil},
		{"different cipher", pqInst, protocol.Instance{Kind: protocol.KindPQNoise, KEM: "MLKEM768-X25519", Cipher: protocol.CipherAESGCM, Hash: protocol.HashBLAKE2b}, nil, nil},
		{"different nike", xxInst, protocol.Instance{Kind: protocol.KindNoise, NIKE: "x448", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}, nil, nil},
		{"longer nike first", protocol.Instance{Kind: protocol.KindNoise, NIKE: "x448", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}, xxInst, nil, nil},
		{"different kem", pqInst, protocol.Instance{Kind: protocol.KindPQNoise, KEM: "MLKEM1024-X448", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}, nil, nil},
		{"prologue binding", xxInst, xxInst, []byte("a"), []byte("b")},
		{"binding vs none", pqInst, pqInst, []byte("a"), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ini, err := Initiator(c.i, staticFor(t, c.i), nil, c.bi)
			if err != nil {
				t.Fatal(err)
			}
			res, err := Responder(c.r, staticFor(t, c.r), c.br)
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = runPair(t, ini, res)
			if !errors.Is(err, ErrProtocolMismatch) {
				t.Fatalf("want ErrProtocolMismatch, got %v", err)
			}
			if !strings.Contains(err.Error(), "protocol mismatch") {
				t.Fatalf("message %q", err)
			}
		})
	}
}

func TestKeyKindMustMatchInstance(t *testing.T) {
	if _, err := Initiator(pqInst, staticFor(t, xxInst), nil, nil); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("nike key for pqnoise: %v", err)
	}
	if _, err := Responder(xxInst, staticFor(t, pqInst), nil); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("kem key for noise: %v", err)
	}
	other := protocol.Instance{Kind: protocol.KindPQNoise, KEM: "MLKEM1024-X448", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}
	if _, err := Responder(other, staticFor(t, pqInst), nil); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("wrong kem scheme: %v", err)
	}
	if _, err := Responder(protocol.Instance{Kind: "tls"}, staticFor(t, pqInst), nil); !errors.Is(err, protocol.ErrInvalid) {
		t.Fatalf("invalid instance: %v", err)
	}
}

func TestStepAPI(t *testing.T) {
	cs, ss := staticFor(t, pqInst), staticFor(t, pqInst)
	ini, _ := Initiator(pqInst, cs, nil, nil)
	res, _ := Responder(pqInst, ss, nil)
	if ini.Done() || ini.Session() != nil {
		t.Fatal("done before start")
	}
	// Out of order: the responder may not write first (fatal for that
	// handshake, so use a throwaway one).
	if other, _ := Responder(pqInst, ss, nil); other == nil {
		t.Fatal("responder")
	} else if _, err := other.WriteMessage(nil); !errors.Is(err, ErrHandshakeState) {
		t.Fatalf("responder wrote first: %v", err)
	}
	payloads := [][]byte{[]byte("m1"), []byte("m2"), []byte("m3"), []byte("m4")}
	writer, reader := ini, res
	for i := 0; !ini.Done() || !res.Done(); i++ {
		msg, err := writer.WriteMessage(payloads[i])
		if err != nil {
			t.Fatal(err)
		}
		pt, err := reader.ReadMessage(msg)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pt, payloads[i]) {
			t.Fatalf("payload %d: %q", i, pt)
		}
		writer, reader = reader, writer
	}
	if ini.Session() == nil || res.Session() == nil {
		t.Fatal("sessions missing")
	}
	// Further calls are refused.
	if _, err := ini.WriteMessage(nil); err == nil {
		t.Fatal("write after done")
	}
	// A peer that hangs up mid-handshake is reported as a mismatch; any
	// other transport error is passed through.
	if _, _, err := Run(mustIni(t), eofRW{}, nil); !errors.Is(err, ErrProtocolMismatch) {
		t.Fatalf("EOF during handshake: %v", err)
	}
	if _, _, err := Run(mustIni(t), failingRW{}, nil); err == nil || errors.Is(err, ErrProtocolMismatch) {
		t.Fatalf("io error expected, got %v", err)
	}
}

func mustIni(t *testing.T) *Handshake {
	h, err := Initiator(xxInst, staticFor(t, xxInst), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

var errRW = errors.New("transport broke")

type failingRW struct{}

func (failingRW) Read([]byte) (int, error)  { return 0, errRW }
func (failingRW) Write([]byte) (int, error) { return 0, errRW }

type eofRW struct{}

func (eofRW) Read([]byte) (int, error)    { return 0, io.EOF }
func (eofRW) Write(p []byte) (int, error) { return len(p), nil }

// An initiator that refuses the responder's static key (a pin mismatch or
// OnPeerStatic saying no) stops after message 2: the responder never sees
// message 3 and so never learns the initiator's static key.
func TestPeerStaticCheckedBeforeMessage3(t *testing.T) {
	for _, inst := range []protocol.Instance{xxInst, pqInst} {
		t.Run(inst.Kind, func(t *testing.T) {
			cs, ss, other := staticFor(t, inst), staticFor(t, inst), staticFor(t, inst)
			// Pin mismatch.
			ini, _ := Initiator(inst, cs, other.Public(), nil)
			res, _ := Responder(inst, ss, nil)
			_, _, err := runPair(t, ini, res)
			if !errors.Is(err, ErrPeerStatic) {
				t.Fatalf("want ErrPeerStatic, got %v", err)
			}
			if res.PeerStatic() != nil || res.Done() {
				t.Fatal("impostor responder learned the initiator's static key")
			}
			// Hook refusal.
			refused := errors.New("no thanks")
			var seen []byte
			ini, _ = Initiator(inst, cs, nil, nil)
			ini.OnPeerStatic = func(rs []byte) error { seen = rs; return refused }
			res, _ = Responder(inst, ss, nil)
			_, _, err = runPair(t, ini, res)
			if !errors.Is(err, refused) {
				t.Fatalf("want hook error, got %v", err)
			}
			if string(seen) != string(ss.Public()) {
				t.Fatal("hook did not see the responder's static key")
			}
			if res.PeerStatic() != nil || res.Done() {
				t.Fatal("refused responder learned the initiator's static key")
			}
			// Hook acceptance completes, and both sides report the peer.
			ini, _ = Initiator(inst, cs, nil, nil)
			calls := 0
			ini.OnPeerStatic = func([]byte) error { calls++; return nil }
			res, _ = Responder(inst, ss, nil)
			si, sr, err := runPair(t, ini, res)
			if err != nil || calls != 1 {
				t.Fatalf("%v, %d hook calls", err, calls)
			}
			if string(si.PeerStatic) != string(ss.Public()) || string(sr.PeerStatic) != string(cs.Public()) || string(res.PeerStatic()) != string(cs.Public()) {
				t.Fatal("peer statics")
			}
		})
	}
}
