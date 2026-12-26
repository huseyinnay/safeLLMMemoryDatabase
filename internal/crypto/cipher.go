package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// KeySize is 32 bytes (256 bits) for AES-256-GCM.
	KeySize = 32
	// NonceSize is 12 bytes (96 bits), standard for GCM.
	NonceSize = 12
)

// Cipher provides AES-256-GCM authenticated encryption with per-user AAD binding
// and domain-separated HMAC-SHA256 hashing for privacy-preserving deduplication.
type Cipher struct {
	aead    cipher.AEAD
	hmacKey []byte
}

// New creates a Cipher from a raw 32-byte key.
func New(key []byte) (*Cipher, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("crypto: key must be exactly %d bytes (got %d)", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: aes init failed: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: gcm init failed: %w", err)
	}

	// Derive a domain-separated HMAC subkey so the AES key is never reused directly for HMAC.
	h := sha256.New()
	_, _ = h.Write([]byte("safellm-memory-hmac-v1:"))
	_, _ = h.Write(key)
	hmacKey := h.Sum(nil)

	return &Cipher{
		aead:    aead,
		hmacKey: hmacKey,
	}, nil
}

// LoadKeyFromFile reads a 256-bit key from an owner-only (0600/0400) secret file
// (supports 64-char hex, standard/raw base64 encoding of 32 bytes, or raw 32 bytes).
func LoadKeyFromFile(path string) ([]byte, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("crypto: resolve key file failed: %w", err)
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("crypto: stat key file failed: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("crypto: key file must be a regular file")
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("crypto: insecure permissions %#o on key file (must be 0600 or 0400)", st.Mode().Perm())
	}
	if st.Size() > 4096 {
		return nil, fmt.Errorf("crypto: key file unexpectedly large (%d bytes)", st.Size())
	}
	raw, err := os.ReadFile(resolved)
	if err != nil {
		return nil, fmt.Errorf("crypto: read key file failed: %w", err)
	}
	defer Wipe(raw)
	return ParseKey(raw)
}

// ParseKey decodes a 256-bit key from raw 32 bytes, 64-char hex, or base64.
func ParseKey(raw []byte) ([]byte, error) {
	if len(raw) == KeySize {
		out := make([]byte, KeySize)
		copy(out, raw)
		return out, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == KeySize*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == KeySize {
			return decoded, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if decoded, err := enc.DecodeString(trimmed); err == nil && len(decoded) == KeySize {
			return decoded, nil
		}
	}
	return nil, errors.New("crypto: invalid AES-256 key format (expected 64-char hex, base64 of 32 bytes, or raw 32 bytes)")
}

// Encrypt encrypts plaintext with AES-256-GCM using a fresh 96-bit CSPRNG nonce and
// binds userID as Additional Authenticated Data (AAD) for cryptographic user isolation.
func (c *Cipher) Encrypt(userID, plaintext string) (ciphertext, nonce []byte, err error) {
	if userID == "" {
		return nil, nil, errors.New("crypto: userID is required for AAD binding")
	}
	nonce = make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("crypto: nonce generation failed: %w", err)
	}
	aad := buildAAD(userID)
	pt := []byte(plaintext)
	defer Wipe(pt)
	ct := c.aead.Seal(nil, nonce, pt, aad)
	return ct, nonce, nil
}

// Decrypt authenticates and decrypts ciphertext using the given nonce and userID AAD.
// If ciphertext was tampered with or belongs to a different userID, decryption fails.
func (c *Cipher) Decrypt(userID string, ciphertext, nonce []byte) (string, error) {
	if userID == "" {
		return "", errors.New("crypto: userID is required for AAD verification")
	}
	if len(nonce) != NonceSize {
		return "", fmt.Errorf("crypto: invalid nonce length %d", len(nonce))
	}
	aad := buildAAD(userID)
	pt, err := c.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return "", errors.New("crypto: authentication or decryption failed")
	}
	defer Wipe(pt)
	return string(pt), nil
}

// FactHash returns a deterministic, per-user keyed HMAC-SHA256 hex digest of a normalized fact.
// Used for per-user deduplication without storing plaintext in the database.
func (c *Cipher) FactHash(userID, fact string) string {
	norm := NormalizeFact(fact)
	mac := hmac.New(sha256.New, c.hmacKey)
	_, _ = mac.Write([]byte(userID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(norm))
	return hex.EncodeToString(mac.Sum(nil))
}

// NormalizeFact canonicalizes whitespace and case for consistent deduplication.
func NormalizeFact(s string) string {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(s)))
	return strings.Join(fields, " ")
}

func buildAAD(userID string) []byte {
	return []byte("user_memories:v1:" + userID)
}

// Wipe zeroes a byte slice in memory.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
