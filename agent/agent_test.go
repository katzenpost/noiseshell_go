package agent

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/adapter"
	"github.com/katzenpost/hpqc/kem/combiner"
	"github.com/katzenpost/hpqc/kem/schemes"
	nikeschemes "github.com/katzenpost/hpqc/nike/schemes"
	"golang.org/x/crypto/blake2b"

	"github.com/katzenpost/noiseshell_go/keyfile"
)

type kemScheme = kem.Scheme

func genKey(t *testing.T, kind, scheme string) *keyfile.Key {
	t.Helper()
	k, err := keyfile.Generate(kind, scheme, nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// serve starts an agent on a temp socket and returns a connected client.
func serve(t *testing.T, confirm Confirmer) (*Client, *Store) {
	t.Helper()
	dir := t.TempDir()
	store := NewStore(confirm)
	srv, err := Listen(dir+"/agent.sock", store, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go srv.Serve(ctx)
	t.Cleanup(cancel)
	c, err := Dial(srv.Path())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, store
}

func TestAddListRemoveAndDH(t *testing.T) {
	c, _ := serve(t, nil)
	k := genKey(t, keyfile.KindNIKE, "x25519")
	if err := c.Add(k.Kind, k.Scheme, "laptop", k.Private, Constraints{}); err != nil {
		t.Fatal(err)
	}
	ids, err := c.List()
	if err != nil || len(ids) != 1 || ids[0].Comment != "laptop" || ids[0].Kind != "nike" {
		t.Fatalf("list %+v %v", ids, err)
	}
	fp := ids[0].Fingerprint
	// A DH through the agent equals a software DH with the same peer.
	peer := genKey(t, keyfile.KindNIKE, "x25519")
	peerBackend, _ := SoftKey(peer)
	got, err := c.dh(fp, peerBackend.Public(), "host:1", Binding{})
	if err != nil {
		t.Fatal(err)
	}
	soft, _ := SoftKey(k)
	want, _ := soft.(NIKEBackend).DH(peerBackend.Public())
	if string(got) != string(want) {
		t.Fatal("agent DH differs from software DH")
	}
	if err := c.Remove(fp); err != nil {
		t.Fatal(err)
	}
	if ids, _ := c.List(); len(ids) != 0 {
		t.Fatalf("still listed: %+v", ids)
	}
}

func TestDecapsulateThroughAgent(t *testing.T) { decapThroughAgent(t, "MLKEM768-X25519") }

// TestDecapMcEliece: a Classic McEliece public key (in the list reply and
// as the binding's peer static key) is 1.3 MiB. The test names stay short:
// the temp dir holds the agent socket, and macOS limits a unix socket path
// to 104 bytes.
func TestDecapMcEliece(t *testing.T) { decapThroughAgent(t, "mceliece8192128-X25519") }

func decapThroughAgent(t *testing.T, scheme string) {
	c, _ := serve(t, nil)
	k := genKey(t, keyfile.KindKEM, scheme)
	if err := c.Add(k.Kind, k.Scheme, "", k.Private, Constraints{}); err != nil {
		t.Fatal(err)
	}
	ids, err := c.List()
	if err != nil || len(ids) != 1 {
		t.Fatalf("list: %d, %v", len(ids), err)
	}
	fp := ids[0].Fingerprint
	s := schemes.ByName(scheme)
	pub, err := s.UnmarshalBinaryPublicKey(ids[0].Public)
	if err != nil {
		t.Fatal(err)
	}
	ct, ss, err := s.Encapsulate(pub)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.decapsulate(fp, ct, "host:1", Binding{PeerStatic: ids[0].Public})
	if err != nil || string(got) != string(ss) {
		t.Fatalf("decapsulate mismatch: %v", err)
	}
}

func TestLockHidesAndRefuses(t *testing.T) {
	c, _ := serve(t, nil)
	k := genKey(t, keyfile.KindNIKE, "x25519")
	c.Add(k.Kind, k.Scheme, "", k.Private, Constraints{})
	ids, _ := c.List()
	fp := ids[0].Fingerprint
	pass := []byte("open sesame")
	if err := c.Lock(pass); err != nil {
		t.Fatal(err)
	}
	if ids, _ := c.List(); len(ids) != 0 {
		t.Fatal("locked agent listed identities")
	}
	if _, err := c.dh(fp, k.Public, "h:1", Binding{}); err == nil {
		t.Fatal("locked agent performed a DH")
	}
	if err := c.Unlock([]byte("wrong")); err == nil {
		t.Fatal("unlocked with the wrong passphrase")
	}
	if err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if ids, _ := c.List(); len(ids) != 1 {
		t.Fatal("unlock did not restore identities")
	}
}

func TestLifetimeExpiry(t *testing.T) {
	c, store := serve(t, nil)
	k := genKey(t, keyfile.KindNIKE, "x25519")
	fp, err := store.Add(k.Kind, k.Scheme, "", k.Private, Constraints{LifetimeSeconds: 1})
	if err != nil {
		t.Fatal(err)
	}
	// Force expiry by backdating.
	store.mu.Lock()
	store.ids[fp].expiry = time.Now().Add(-time.Second)
	store.mu.Unlock()
	if ids, _ := c.List(); len(ids) != 0 {
		t.Fatal("expired key still listed")
	}
	if _, err := c.dh(fp, k.Public, "h:1", Binding{}); !isNoKey(err) {
		t.Fatalf("expired key usable: %v", err)
	}
}

func isNoKey(err error) bool { return err != nil && err.Error() == ErrNoKey.Error() }

func TestConfirmRefusedWithoutTTY(t *testing.T) {
	// nil Confirmer stands in for "no terminal".
	c, _ := serve(t, nil)
	k := genKey(t, keyfile.KindNIKE, "x25519")
	c.Add(k.Kind, k.Scheme, "", k.Private, Constraints{Confirm: true})
	ids, _ := c.List()
	if _, err := c.dh(ids[0].Fingerprint, k.Public, "h:1", Binding{}); err == nil {
		t.Fatal("confirm key used with no terminal")
	}
	// A confirmer that says no also refuses.
	c2, _ := serve(t, func(string, string, string) (bool, error) { return false, nil })
	c2.Add(k.Kind, k.Scheme, "", k.Private, Constraints{Confirm: true})
	ids2, _ := c2.List()
	if _, err := c2.dh(ids2[0].Fingerprint, k.Public, "h:1", Binding{}); err == nil {
		t.Fatal("confirm key used after a declined prompt")
	}
}

func TestDestinationConstraint(t *testing.T) {
	c, _ := serve(t, nil)
	k := genKey(t, keyfile.KindNIKE, "x25519")
	proto := "Noise_XX_x25519_ChaChaPoly_BLAKE2b"
	c.Add(k.Kind, k.Scheme, "", k.Private, Constraints{Hosts: []string{"allowed:7447", proto}})
	ids, _ := c.List()
	fp := ids[0].Fingerprint
	peer := genKey(t, keyfile.KindNIKE, "x25519")
	// Allowed by exact host:port.
	if _, err := c.dh(fp, peer.Public, "allowed:7447", Binding{}); err != nil {
		t.Fatalf("allowed host refused: %v", err)
	}
	// Allowed by protocol-string match via the binding hash.
	ph := blake2b.Sum256([]byte(proto))
	if _, err := c.dh(fp, peer.Public, "other:1", Binding{ProtocolHash: ph[:]}); err != nil {
		t.Fatalf("allowed protocol refused: %v", err)
	}
	// Refused: neither the dest nor the protocol matches.
	if _, err := c.dh(fp, peer.Public, "forbidden:1", Binding{}); err == nil {
		t.Fatal("forbidden destination allowed")
	}
}

func TestCombineAndNIKEAsKEM(t *testing.T) {
	// NIKEAsKEM over a software x25519 equals hpqc's adapter.FromNIKE over
	// the same key for the same ciphertext (wire-compatible).
	k := genKey(t, keyfile.KindNIKE, "x25519")
	soft, _ := SoftKey(k)
	ak, err := NIKEAsKEM(soft.(NIKEBackend))
	if err != nil {
		t.Fatal(err)
	}
	eph := genKey(t, keyfile.KindNIKE, "x25519") // its public is the adapter ciphertext
	got, err := ak.Decapsulate(eph.Public)
	if err != nil || len(got) != 32 {
		t.Fatalf("NIKEAsKEM decapsulate: %d %v", len(got), err)
	}
	adapted := adapter.FromNIKE(nikeschemes.ByName("x25519"))
	priv, err := adapted.UnmarshalBinaryPrivateKey(k.Private)
	if err != nil {
		t.Fatal(err)
	}
	want, err := adapted.Decapsulate(priv, eph.Public)
	if err != nil || string(got) != string(want) {
		t.Fatalf("NIKEAsKEM differs from adapter.FromNIKE: %v", err)
	}
	// Combine applies the split-PRF over its legs: for one leg, Decapsulate
	// equals SplitPRF of that leg's own secret and ciphertext.
	kk := genKey(t, keyfile.KindKEM, "MLKEM768-X25519")
	softK, _ := SoftKey(kk)
	comb, err := Combine("hybrid", softK.(KEMBackend))
	if err != nil {
		t.Fatal(err)
	}
	s := schemes.ByName("MLKEM768-X25519")
	pub, _ := s.UnmarshalBinaryPublicKey(comb.Public())
	ct, _, _ := s.Encapsulate(pub)
	legSecret, _ := softK.(KEMBackend).Decapsulate(ct)
	want2, err := combiner.SplitPRF([][]byte{legSecret}, [][]byte{ct})
	if err != nil {
		t.Fatal(err)
	}
	out, err := comb.Decapsulate(ct)
	if err != nil || string(out) != string(want2) {
		t.Fatalf("combine decapsulate: %v", err)
	}
}

// No reply ever carries the private key material: the response type has no
// private field, so every operation's serialized reply is scanned for the
// key's private bytes and must not contain them.
func TestNoPrivateMaterialOnWire(t *testing.T) {
	store := NewStore(nil)
	srv := &Server{store: store, log: slogDiscard()}
	k := genKey(t, keyfile.KindKEM, "MLKEM768-X25519")
	fp, err := store.Add(k.Kind, k.Scheme, "", k.Private, Constraints{})
	if err != nil {
		t.Fatal(err)
	}
	ids := store.List()
	s := schemeByName(t, "MLKEM768-X25519")
	pub, _ := s.UnmarshalBinaryPublicKey(ids[0].Public)
	ct, _, _ := s.Encapsulate(pub)
	reqs := []*request{
		{Op: opList},
		{Op: opDecap, Fingerprint: fp, Ciphertext: ct},
	}
	for _, req := range reqs {
		resp := srv.handle(req)
		b, err := encMode.Marshal(resp)
		if err != nil {
			t.Fatal(err)
		}
		if contains(b, k.Private) {
			t.Fatalf("op %d reply carried private key material", req.Op)
		}
	}
}

func contains(haystack, needle []byte) bool {
	if len(needle) == 0 {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if string(haystack[i:i+len(needle)]) == string(needle) {
			return true
		}
	}
	return false
}

func slogDiscard() *slog.Logger { return slog.New(slog.DiscardHandler) }

func schemeByName(t *testing.T, name string) kemScheme {
	t.Helper()
	s := schemes.ByName(name)
	if s == nil {
		t.Fatalf("no scheme %q", name)
	}
	return s
}
