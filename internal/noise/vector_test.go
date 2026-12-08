package noise

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nikeschemes "github.com/katzenpost/hpqc/nike/schemes"
	"github.com/katzenpost/nyquist"
	nycipher "github.com/katzenpost/nyquist/cipher"
	"github.com/katzenpost/nyquist/dh"
	nyhash "github.com/katzenpost/nyquist/hash"
	"github.com/katzenpost/nyquist/pattern"

	"github.com/katzenpost/noiseshell_go/internal/agent"
	"github.com/katzenpost/noiseshell_go/internal/keyfile"
	"github.com/katzenpost/noiseshell_go/internal/protocol"
)

var update = flag.Bool("update", false, "rewrite testdata/handshake.json")

// transcript is one entry of testdata/handshake.json. Inputs: the protocol
// string, the transport binding, each side's static private material (as
// in a key file: raw NIKE private key or KEM seed) and the bytes each
// side's RNG hands out (consumed in order by ephemeral generation). Outputs:
// the handshake messages (empty payloads), the handshake hash, the Split
// keys k1 (initiator to responder) and k2, and the derived stream keys.
// pqXX transcripts cannot be reproduced because hpqc's Encapsulate draws
// its own randomness; those entries carry only the static public keys and
// the prologue.
type transcript struct {
	Protocol        string      `json:"protocol"`
	Binding         string      `json:"binding_hex"`
	InitiatorStatic string      `json:"initiator_static_private_hex"`
	ResponderStatic string      `json:"responder_static_private_hex"`
	InitiatorRNG    string      `json:"initiator_rng_hex,omitempty"`
	ResponderRNG    string      `json:"responder_rng_hex,omitempty"`
	InitiatorPublic string      `json:"initiator_static_public_hex"`
	ResponderPublic string      `json:"responder_static_public_hex"`
	Prologue        string      `json:"prologue_hex"`
	Messages        []string    `json:"messages_hex,omitempty"`
	HandshakeHash   string      `json:"handshake_hash_hex,omitempty"`
	K1              string      `json:"k1_hex,omitempty"`
	K2              string      `json:"k2_hex,omitempty"`
	StreamKeys      []streamKey `json:"stream_keys,omitempty"`
}

type streamKey struct {
	ID  uint64 `json:"stream_id"`
	I2R string `json:"initiator_to_responder_hex"`
	R2I string `json:"responder_to_initiator_hex"`
}

var vectorStreamIDs = []uint64{1, 2, 7, 1 << 32}

// fixedRNG hands out exactly the given bytes and then fails, so a vector
// records every random byte a side consumed.
type fixedRNG struct{ r *bytes.Reader }

func (f fixedRNG) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if err == io.EOF {
		return n, errors.New("fixedRNG exhausted")
	}
	return n, err
}

func hx(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func staticFromHex(t *testing.T, inst protocol.Instance, private string) StaticKey {
	t.Helper()
	kind, scheme := keyfile.KindKEM, inst.KEM
	if inst.Kind == protocol.KindNoise {
		kind, scheme = keyfile.KindNIKE, inst.NIKE
	}
	k, err := keyfile.FromPrivate(kind, scheme, hx(private))
	if err != nil {
		t.Fatal(err)
	}
	b, err := agent.SoftKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTranscriptVectors(t *testing.T) {
	path := filepath.Join("testdata", "handshake.json")
	var vecs []transcript
	if *update {
		vecs = []transcript{
			{Protocol: "Noise_XX_x25519_ChaChaPoly_BLAKE2b", Binding: "",
				InitiatorStatic: strings.Repeat("11", 32), ResponderStatic: strings.Repeat("22", 32),
				InitiatorRNG: strings.Repeat("33", 32), ResponderRNG: strings.Repeat("44", 32)},
			{Protocol: "Noise_XX_x25519_AESGCM_SHA256", Binding: hex.EncodeToString([]byte("transport binding")),
				InitiatorStatic: strings.Repeat("55", 32), ResponderStatic: strings.Repeat("66", 32),
				InitiatorRNG: strings.Repeat("77", 32), ResponderRNG: strings.Repeat("88", 32)},
			{Protocol: "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b", Binding: "",
				InitiatorStatic: strings.Repeat("99", 96), ResponderStatic: strings.Repeat("aa", 96)},
		}
	} else {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &vecs); err != nil {
			t.Fatal(err)
		}
	}
	for i := range vecs {
		v := &vecs[i]
		t.Run(v.Protocol, func(t *testing.T) {
			inst, err := protocol.Parse("v", v.Protocol)
			if err != nil {
				t.Fatal(err)
			}
			binding := hx(v.Binding)
			is, rs := staticFromHex(t, inst, v.InitiatorStatic), staticFromHex(t, inst, v.ResponderStatic)
			prologue, err := Prologue(inst, binding)
			if err != nil {
				t.Fatal(err)
			}
			got := transcript{Protocol: v.Protocol, Binding: v.Binding, InitiatorStatic: v.InitiatorStatic, ResponderStatic: v.ResponderStatic,
				InitiatorRNG: v.InitiatorRNG, ResponderRNG: v.ResponderRNG,
				InitiatorPublic: hex.EncodeToString(is.Public()), ResponderPublic: hex.EncodeToString(rs.Public()),
				Prologue: hex.EncodeToString(prologue)}
			if inst.Kind == protocol.KindPQNoise {
				compare(t, v, &got, path)
				return
			}
			ini, err := newHandshake(inst, is, nil, binding, true, fixedRNG{bytes.NewReader(hx(v.InitiatorRNG))})
			if err != nil {
				t.Fatal(err)
			}
			res, err := newHandshake(inst, rs, nil, binding, false, fixedRNG{bytes.NewReader(hx(v.ResponderRNG))})
			if err != nil {
				t.Fatal(err)
			}
			writer, reader := ini, res
			for !ini.Done() || !res.Done() {
				msg, err := writer.WriteMessage(nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := reader.ReadMessage(msg); err != nil {
					t.Fatal(err)
				}
				got.Messages = append(got.Messages, hex.EncodeToString(msg))
				writer, reader = reader, writer
			}
			si, sr := ini.Session(), res.Session()
			got.HandshakeHash = hex.EncodeToString(si.HandshakeHash)
			got.K1, got.K2 = hex.EncodeToString(si.k1), hex.EncodeToString(si.k2)
			if !bytes.Equal(si.k1, sr.k1) || !bytes.Equal(si.k2, sr.k2) {
				t.Fatal("split keys differ between sides")
			}
			for _, id := range vectorStreamIDs {
				got.StreamKeys = append(got.StreamKeys, streamKey{ID: id,
					I2R: hex.EncodeToString(DeriveStreamKey(si.k1, id)),
					R2I: hex.EncodeToString(DeriveStreamKey(si.k2, id))})
			}
			checkAgainstNyquist(t, inst, v, prologue, si)
			compare(t, v, &got, path)
		})
	}
	if *update {
		b, err := json.MarshalIndent(vecs, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func compare(t *testing.T, want, got *transcript, path string) {
	t.Helper()
	if *update {
		*want = *got
		return
	}
	wb, _ := json.MarshalIndent(want, "", "  ")
	gb, _ := json.MarshalIndent(got, "", "  ")
	if !bytes.Equal(wb, gb) {
		t.Fatalf("vector %s differs:\n%s\nwant\n%s", path, gb, wb)
	}
}

// checkAgainstNyquist re-runs the XX handshake with nyquist alone (plain
// cipher, raw keys) and proves that our captured Split keys are nyquist's:
// its cs1 encrypts what our Recv (responder side, k1) decrypts, and the
// handshake hashes agree.
func checkAgainstNyquist(t *testing.T, inst protocol.Instance, v *transcript, prologue []byte, si *Session) {
	t.Helper()
	impl := dh.FromNIKE(nikeschemes.ByName(inst.NIKE))
	proto := &nyquist.Protocol{Pattern: pattern.FromString(inst.Pattern()), DH: impl, Cipher: nycipher.FromString(inst.Cipher), Hash: nyhash.FromString(inst.Hash)}
	mk := func(private string, rng string, initiator bool) *nyquist.HandshakeState {
		kp, err := impl.ParsePrivateKey(hx(private))
		if err != nil {
			t.Fatal(err)
		}
		hs, err := nyquist.NewHandshake(&nyquist.HandshakeConfig{Protocol: proto, Prologue: prologue, IsInitiator: initiator,
			DH: &nyquist.DHConfig{LocalStatic: kp}, Rng: fixedRNG{bytes.NewReader(hx(rng))}})
		if err != nil {
			t.Fatal(err)
		}
		return hs
	}
	ini, res := mk(v.InitiatorStatic, v.InitiatorRNG, true), mk(v.ResponderStatic, v.ResponderRNG, false)
	writer, reader := ini, res
	var err error
	for !errors.Is(err, nyquist.ErrDone) {
		var msg []byte
		msg, err = writer.WriteMessage(nil, nil)
		if err != nil && !errors.Is(err, nyquist.ErrDone) {
			t.Fatal(err)
		}
		if _, err = reader.ReadMessage(nil, msg); err != nil && !errors.Is(err, nyquist.ErrDone) {
			t.Fatal(err)
		}
		writer, reader = reader, writer
	}
	st := ini.GetStatus()
	if !bytes.Equal(st.HandshakeHash, si.HandshakeHash) {
		t.Fatal("handshake hash differs from nyquist's")
	}
	ct, err := st.CipherStates[0].EncryptWithAd(nil, []byte("ad"), []byte("from nyquist cs1"))
	if err != nil {
		t.Fatal(err)
	}
	responderRecv, err := newCipherState(si.cipher, si.k1)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := responderRecv.Decrypt(nil, []byte("ad"), ct)
	if err != nil || string(pt) != "from nyquist cs1" {
		t.Fatalf("captured k1 is not nyquist's cs1 key: %v", err)
	}
	ct, _ = si.Send.Encrypt(nil, nil, []byte("from our k1"))
	pt, err = res.GetStatus().CipherStates[0].DecryptWithAd(nil, nil, ct)
	if err != nil || string(pt) != "from our k1" {
		t.Fatalf("nyquist responder cs1 cannot read our Send: %v", err)
	}
}
