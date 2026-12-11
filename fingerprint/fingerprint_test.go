package fingerprint

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

const wordlistSHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

func fp(b byte) string {
	d := make([]byte, DigestSize)
	for i := range d {
		d[i] = b
	}
	return Prefix + base64.RawStdEncoding.EncodeToString(d)
}

func TestWordlist(t *testing.T) {
	sum := sha256.Sum256([]byte(wordlistText))
	if hex.EncodeToString(sum[:]) != wordlistSHA256 {
		t.Fatal("wordlist.txt is not the BIP-39 English list")
	}
	if len(words) != wordlistSize {
		t.Fatalf("%d words", len(words))
	}
}

func TestWordsVectors(t *testing.T) {
	for _, c := range []struct {
		b    byte
		want string
	}{
		{0x00, "abandon abandon abandon abandon abandon abandon"},
		{0xff, "zoo zoo zoo zoo zoo zoo"},
	} {
		got, err := Words(fp(c.b))
		if err != nil || got != c.want {
			t.Fatalf("%#x: %q %v", c.b, got, err)
		}
	}
	a, _ := Words(fp(0x01))
	b, _ := Words(fp(0x02))
	if a == b || len(strings.Fields(a)) != WordCount {
		t.Fatalf("%q %q", a, b)
	}
}

func TestBadFingerprint(t *testing.T) {
	for _, s := range []string{"", "BLAKE2b:", "SHA256:" + strings.TrimPrefix(fp(1), Prefix), Prefix + "!!", Prefix + "AAAA"} {
		if _, err := Words(s); !errors.Is(err, ErrFingerprint) {
			t.Fatalf("%q: %v", s, err)
		}
		if _, err := Art(s, false); !errors.Is(err, ErrFingerprint) {
			t.Fatalf("art %q: %v", s, err)
		}
	}
}

func TestArt(t *testing.T) {
	plain, err := Art(fp(0x5a), false)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(plain, "\n"), "\n")
	if len(lines) != ArtSize+2 {
		t.Fatalf("%d lines:\n%s", len(lines), plain)
	}
	for _, l := range lines {
		if n := utf8.RuneCountInString(l); n != ArtSize*cellWidth+2 {
			t.Fatalf("line width %d: %q", n, l)
		}
	}
	// Mirrored: each row reads the same both ways.
	for _, l := range lines[1 : len(lines)-1] {
		r := []rune(l)
		for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
			if r[i] != r[j] && !(r[i] == '│' && r[j] == '│') {
				t.Fatalf("not mirrored: %q", l)
			}
		}
	}
	if strings.Contains(plain, "\x1b") {
		t.Fatal("plain art has escapes")
	}
	color, _ := Art(fp(0x5a), true)
	if !strings.Contains(color, "\x1b[38;2;") {
		t.Fatal("colour art has no 24-bit colour")
	}
	other, _ := Art(fp(0xa5), false)
	if other == plain {
		t.Fatal("different digests, same art")
	}
	again, _ := Art(fp(0x5a), false)
	if again != plain {
		t.Fatal("not deterministic")
	}
}

func TestShow(t *testing.T) {
	s, err := Show(fp(0), "X25519", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{fp(0), "X25519", "abandon abandon"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q:\n%s", want, s)
		}
	}
}
