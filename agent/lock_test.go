package agent

import (
	"bytes"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/katzenpost/noiseshell_go/keyfile"
)

// testKDF keeps the lock tests fast; production uses keyfile.DefaultKDF.
var testKDF = keyfile.KDFParams{Time: 1, MemoryKiB: 8, Threads: 1}

// TestLockVerifierIsArgon2id: the lock passphrase is kept only as an
// Argon2id output under a fresh random salt, never a fast hash.
func TestLockVerifierIsArgon2id(t *testing.T) {
	store := NewStore(nil)
	if store.lockKDF != keyfile.DefaultKDF() {
		t.Fatalf("lock KDF %+v, want the key file default", store.lockKDF)
	}
	store.lockKDF = testKDF
	pass := []byte("correct horse")
	if err := store.Lock(pass); err != nil {
		t.Fatal(err)
	}
	salt := append([]byte(nil), store.lockSalt...)
	want := argon2.IDKey(pass, salt, testKDF.Time, testKDF.MemoryKiB, uint8(testKDF.Threads), keyfile.KeySize)
	if len(salt) != keyfile.SaltSize || !bytes.Equal(store.lockVerifier, want) {
		t.Fatal("lock verifier is not Argon2id(passphrase, salt)")
	}
	if err := store.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if store.lockVerifier != nil || store.lockSalt != nil {
		t.Fatal("unlock left the verifier in memory")
	}
	if err := store.Lock(pass); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(store.lockSalt, salt) {
		t.Fatal("lock salt reused")
	}
}

// TestUnlockBackoff: each failed unlock is delayed by one more backoff
// step, as ssh-agent's are; a good unlock resets the count.
func TestUnlockBackoff(t *testing.T) {
	store := NewStore(nil)
	store.lockKDF = testKDF
	const step = 40 * time.Millisecond
	store.unlockStep = step
	pass := []byte("pass")
	if err := store.Lock(pass); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		start := time.Now()
		if err := store.Unlock([]byte("wrong")); err == nil {
			t.Fatal("wrong passphrase unlocked")
		}
		if d := time.Since(start); d < time.Duration(i)*step {
			t.Fatalf("failure %d answered after %v, want at least %v", i, d, time.Duration(i)*step)
		}
	}
	if err := store.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if store.unlockFails != 0 {
		t.Fatalf("failure count %d after a good unlock", store.unlockFails)
	}
}

// TestUnlockBackoffCapped: the delay stops growing at MaxUnlockFailures
// steps.
func TestUnlockBackoffCapped(t *testing.T) {
	store := NewStore(nil)
	store.unlockFails = MaxUnlockFailures + 5
	if d := store.failDelayLocked(); d != MaxUnlockFailures*UnlockBackoffStep {
		t.Fatalf("delay %v", d)
	}
}
