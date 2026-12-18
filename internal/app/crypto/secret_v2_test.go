package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"io"
	"strings"
	"testing"
)

// v2 roundtrip with a field binding; the same ciphertext must not
// open under a different binding or the empty binding (transplant
// resistance), and v1 ciphertexts from existing stores still open.
func TestSecretV2AADBinding(t *testing.T) {
	aead, err := NewSecretAEAD("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := EncryptSecretAAD(aead, "refresh-token-value", "drive:a@example.com:refresh_token")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, EncPrefixV2) {
		t.Fatalf("v2 prefix missing: %q", enc)
	}
	dec, err := DecryptSecretAAD(aead, enc, "drive:a@example.com:refresh_token")
	if err != nil || dec != "refresh-token-value" {
		t.Fatalf("bound roundtrip = %q, %v", dec, err)
	}
	if _, err := DecryptSecretAAD(aead, enc, "drive:b@example.com:refresh_token"); err == nil {
		t.Fatal("ciphertext opened under a different field binding")
	}
	if _, err := DecryptSecret(aead, enc); err == nil {
		t.Fatal("field-bound ciphertext opened with the empty binding")
	}

	// Default-binding values open through the plain API.
	enc2, err := EncryptSecret(aead, "client-secret")
	if err != nil {
		t.Fatal(err)
	}
	if dec, err := DecryptSecret(aead, enc2); err != nil || dec != "client-secret" {
		t.Fatalf("default roundtrip = %q, %v", dec, err)
	}

	// Legacy v1 fixture: AES-GCM with nil AAD, enc:v1: prefix.
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	v1 := EncPrefix + base64.StdEncoding.EncodeToString(
		aead.Seal(nonce, nonce, []byte("legacy-value"), nil))
	if dec, err := DecryptSecret(aead, v1); err != nil || dec != "legacy-value" {
		t.Fatalf("v1 decrypt = %q, %v", dec, err)
	}
	if dec, err := DecryptSecretAAD(aead, v1, "any:binding"); err != nil || dec != "legacy-value" {
		t.Fatalf("v1 decrypt with binding = %q, %v", dec, err)
	}
}

// Unknown future versions are recognised as encrypted (never treated
// as plaintext) but rejected on decrypt.
func TestSecretUnknownVersion(t *testing.T) {
	aead, _ := NewSecretAEAD("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	for _, stored := range []string{"enc:v9:AAAA", "enc:v2:AAAA", "enc:v1:AAAA"} {
		if !IsEncryptedSecret(stored) {
			t.Errorf("IsEncryptedSecret(%q) = false, want true", stored)
		}
	}
	for _, stored := range []string{"", "plaintext", "enc:", "enc:v:AAAA", "enc:vx:AAAA"} {
		if IsEncryptedSecret(stored) {
			t.Errorf("IsEncryptedSecret(%q) = true, want false", stored)
		}
	}
	if _, err := DecryptSecret(aead, "enc:v9:AAAA"); err == nil {
		t.Fatal("unknown version decrypted without error")
	}
}

func TestWeakSecretKey(t *testing.T) {
	weak := []string{
		"test-key",
		"password123",
		"correct horse battery staple",
		strings.Repeat("a", 64),
		strings.Repeat("ab", 32),
	}
	for _, key := range weak {
		if !WeakSecretKey(key) {
			t.Errorf("WeakSecretKey(%q) = false, want true", key)
		}
	}
	strong := []string{
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"kX9$mQ2!vR8#nL5&pW3*zT7@hJ4^sD6(fG1)bN0-qA9_wE8+rY5=uI2[oP7]lK3",
	}
	for _, key := range strong {
		if WeakSecretKey(key) {
			t.Errorf("WeakSecretKey(%q) = true, want false", key)
		}
	}
	// Weak keys are warned about, not rejected: existing installs
	// must keep reading their store.
	if _, err := NewSecretAEAD("password123"); err != nil {
		t.Fatalf("weak key rejected: %v", err)
	}
}
