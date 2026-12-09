package keyfile

import (
	"bytes"
	"errors"
	"testing"

	"golang.org/x/crypto/argon2"
)

func TestDeriveKey(t *testing.T) {
	salt := bytes.Repeat([]byte{7}, SaltSize)
	p := KDFParams{Time: 1, MemoryKiB: 8, Threads: 1}
	got, err := DeriveKey([]byte("pw"), salt, p)
	if err != nil {
		t.Fatal(err)
	}
	if want := argon2.IDKey([]byte("pw"), salt, 1, 8, 1, KeySize); !bytes.Equal(got, want) {
		t.Fatal("DeriveKey is not Argon2id")
	}
	if _, err := DeriveKey([]byte("pw"), salt[:4], p); !errors.Is(err, ErrFormat) {
		t.Fatalf("short salt: %v", err)
	}
	if _, err := DeriveKey([]byte("pw"), salt, KDFParams{Time: MaxArgon2Time + 1}); !errors.Is(err, ErrFormat) {
		t.Fatalf("over the cap: %v", err)
	}
}
