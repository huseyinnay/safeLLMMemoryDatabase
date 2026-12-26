package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, KeySize)
	for i := range k {
		k[i] = byte(i + 1)
	}
	return k
}

func TestEncryptDecryptAndUserIsolation(t *testing.T) {
	c, err := New(testKey(t))
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	plaintext := "Kullanıcının adı Ali ve Go ile backend geliştiriyor."
	ct, nonce, err := c.Encrypt("alice", plaintext)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if bytes.Contains(ct, []byte("Ali")) {
		t.Fatal("ciphertext must not contain plaintext")
	}

	got, err := c.Decrypt("alice", ct, nonce)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if got != plaintext {
		t.Fatalf("got %q, want %q", got, plaintext)
	}

	// Cryptographic user isolation: decrypting with another user_id MUST fail due to AAD mismatch.
	if _, err := c.Decrypt("bob", ct, nonce); err == nil {
		t.Fatal("expected decryption with wrong user_id to fail")
	}

	// Tampering with ciphertext MUST fail authentication.
	ct[0] ^= 0xFF
	if _, err := c.Decrypt("alice", ct, nonce); err == nil {
		t.Fatal("expected decryption of tampered ciphertext to fail")
	}
}

func TestFactHashIsolationAndNormalization(t *testing.T) {
	c, err := New(testKey(t))
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	h1 := c.FactHash("alice", "  Go   developer ")
	h2 := c.FactHash("alice", "go developer")
	if h1 != h2 {
		t.Fatalf("expected normalized facts to share hash: %s != %s", h1, h2)
	}

	hBob := c.FactHash("bob", "go developer")
	if h1 == hBob {
		t.Fatal("expected different users to produce distinct fact hashes")
	}
}

func TestParseKeyFormats(t *testing.T) {
	raw := testKey(t)

	if k, err := ParseKey(raw); err != nil || !bytes.Equal(k, raw) {
		t.Fatalf("raw key parse failed: %v", err)
	}
	if k, err := ParseKey([]byte(hex.EncodeToString(raw) + "\n")); err != nil || !bytes.Equal(k, raw) {
		t.Fatalf("hex key parse failed: %v", err)
	}
	if k, err := ParseKey([]byte(base64.StdEncoding.EncodeToString(raw))); err != nil || !bytes.Equal(k, raw) {
		t.Fatalf("base64 key parse failed: %v", err)
	}
	if _, err := ParseKey([]byte("too-short")); err == nil {
		t.Fatal("expected invalid key to fail")
	}
}

func TestLoadKeyFromFilePermissions(t *testing.T) {
	dir := t.TempDir()
	hexKey := []byte(hex.EncodeToString(testKey(t)) + "\n")

	insecurePath := filepath.Join(dir, "insecure.key")
	if err := os.WriteFile(insecurePath, hexKey, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyFromFile(insecurePath); err == nil {
		t.Fatal("expected 0644 key file to be rejected")
	}

	securePath := filepath.Join(dir, "secure.key")
	if err := os.WriteFile(securePath, hexKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyFromFile(securePath); err != nil {
		t.Fatalf("expected 0600 key file to succeed, got: %v", err)
	}
}
