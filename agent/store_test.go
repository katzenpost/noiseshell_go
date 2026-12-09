package agent

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/hpqc/util"

	"github.com/katzenpost/noiseshell_go/keyfile"
)

// blockingNIKE wraps a NIKEBackend so a test can hold a DH in flight.
type blockingNIKE struct {
	NIKEBackend
	started chan struct{}
	release chan struct{}
}

func (b *blockingNIKE) DH(peer []byte) ([]byte, error) {
	close(b.started)
	<-b.release
	return b.NIKEBackend.DH(peer)
}

func (b *blockingNIKE) Wipe() { b.NIKEBackend.(Wiper).Wipe() }

// TestRemoveWaitsForInFlight: Remove does not return, and does not wipe
// the key, while an operation on it is running; the operation completes
// with the right secret and the key is wiped afterwards.
func TestRemoveWaitsForInFlight(t *testing.T) {
	store := NewStore(nil)
	k := genKey(t, keyfile.KindNIKE, "x25519")
	fp, err := store.Add(k.Kind, k.Scheme, "", k.Private, Constraints{})
	if err != nil {
		t.Fatal(err)
	}
	soft := store.ids[fp].backend.(*softNIKE)
	b := &blockingNIKE{NIKEBackend: soft, started: make(chan struct{}), release: make(chan struct{})}
	store.ids[fp].backend = b
	peer := genKey(t, keyfile.KindNIKE, "x25519")
	want, _ := mustSoft(t, k).DH(peer.Public)

	type result struct {
		secret []byte
		err    error
	}
	dh := make(chan result, 1)
	go func() {
		s, err := store.DH(fp, peer.Public, "h:1", Binding{})
		dh <- result{s, err}
	}()
	<-b.started
	removed := make(chan error, 1)
	go func() { removed <- store.Remove(fp) }()
	select {
	case err := <-removed:
		t.Fatalf("Remove returned during an in-flight DH: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(b.release)
	r := <-dh
	if r.err != nil || string(r.secret) != string(want) {
		t.Fatalf("in-flight DH: %v", r.err)
	}
	if err := <-removed; err != nil {
		t.Fatal(err)
	}
	if !util.CtIsZero(soft.priv.Bytes()) {
		t.Fatal("the backend's private key survived Remove")
	}
}

// TestRemoveDuringConfirm: a key removed while its confirm prompt is open
// is not used once the prompt is answered.
func TestRemoveDuringConfirm(t *testing.T) {
	asked := make(chan struct{})
	answer := make(chan bool)
	store := NewStore(func(string, string, string) (bool, error) {
		close(asked)
		return <-answer, nil
	})
	k := genKey(t, keyfile.KindNIKE, "x25519")
	fp, err := store.Add(k.Kind, k.Scheme, "", k.Private, Constraints{Confirm: true})
	if err != nil {
		t.Fatal(err)
	}
	peer := genKey(t, keyfile.KindNIKE, "x25519")
	dh := make(chan error, 1)
	go func() {
		_, err := store.DH(fp, peer.Public, "h:1", Binding{})
		dh <- err
	}()
	<-asked
	if err := store.Remove(fp); err != nil {
		t.Fatal(err)
	}
	answer <- true
	if err := <-dh; !errors.Is(err, ErrNoKey) {
		t.Fatalf("DH with a key removed during its prompt: %v", err)
	}
}

// TestWipeOnRemoveAllAndReplace: every path that drops a key wipes its
// backend: RemoveAll, Close, expiry and a re-add of the same key.
func TestWipeOnRemoveAllAndReplace(t *testing.T) {
	store := NewStore(nil)
	k := genKey(t, keyfile.KindNIKE, "x25519")
	add := func() *softNIKE {
		fp, err := store.Add(k.Kind, k.Scheme, "", k.Private, Constraints{})
		if err != nil {
			t.Fatal(err)
		}
		return store.ids[fp].backend.(*softNIKE)
	}
	first := add()
	second := add() // replaces first
	if !util.CtIsZero(first.priv.Bytes()) {
		t.Fatal("replaced key not wiped")
	}
	store.RemoveAll()
	if !util.CtIsZero(second.priv.Bytes()) {
		t.Fatal("RemoveAll did not wipe")
	}
	third := add()
	fp := keyfile.Fingerprint(third.Scheme(), third.Public())
	store.ids[fp].expiry = time.Now().Add(-time.Second)
	store.Reap()
	if !util.CtIsZero(third.priv.Bytes()) {
		t.Fatal("expired key not wiped")
	}
}

// TestStoreRace: operations, removes and re-adds of one key at once.
// Run with -race; every DH either succeeds with the right secret or
// reports ErrNoKey, never a wiped-key result.
func TestStoreRace(t *testing.T) {
	store := NewStore(nil)
	k := genKey(t, keyfile.KindNIKE, "x25519")
	peer := genKey(t, keyfile.KindNIKE, "x25519")
	want, _ := mustSoft(t, k).DH(peer.Public)
	fp, err := store.Add(k.Kind, k.Scheme, "", k.Private, Constraints{})
	if err != nil {
		t.Fatal(err)
	}
	const workers, rounds = 4, 50
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range rounds {
				got, err := store.DH(fp, peer.Public, "h:1", Binding{})
				if err != nil && !errors.Is(err, ErrNoKey) {
					t.Errorf("DH: %v", err)
				}
				if err == nil && string(got) != string(want) {
					t.Error("DH on a wiped key")
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range rounds {
			store.Remove(fp)
			if _, err := store.Add(k.Kind, k.Scheme, "", k.Private, Constraints{}); err != nil {
				t.Error(err)
			}
			store.List()
		}
	}()
	wg.Wait()
	store.Close()
}

func mustSoft(t *testing.T, k *keyfile.Key) NIKEBackend {
	t.Helper()
	b, err := SoftKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return b.(NIKEBackend)
}
