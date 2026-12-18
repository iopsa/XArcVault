package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"io"
	"testing"
)

// DecryptSecretBound: bound values open only under their binding
// (the unbound fallback must not accept a transplant), while
// legacy v2-empty-binding, v1 and plaintext values open under any
// binding so existing stores migrate instead of breaking.
func TestDecryptSecretBoundFallbackAndTransplant(t *testing.T) {
	aead, err := NewSecretAEAD("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}

	bound, err := EncryptSecretBound(aead, "client-secret-value", "config:client_secret")
	if err != nil {
		t.Fatal(err)
	}
	if dec, err := DecryptSecretBound(aead, bound, "config:client_secret"); err != nil || dec != "client-secret-value" {
		t.Fatalf("bound roundtrip = %q, %v", dec, err)
	}
	// Transplant into another field: neither the wrong binding nor
	// the empty-binding fallback may accept it.
	if _, err := DecryptSecretBound(aead, bound, "config:totp_secret"); err == nil {
		t.Fatal("bound ciphertext transplanted to another field opened via fallback")
	}
	if _, err := DecryptSecretBound(aead, bound, ""); err == nil {
		t.Fatal("bound ciphertext opened with empty binding")
	}
	if SecretNeedsReseal(aead, bound, "config:client_secret") {
		t.Fatal("bound value reported as needing reseal under its own binding")
	}
	if !SecretNeedsReseal(aead, bound, "config:totp_secret") {
		t.Fatal("bound value not reported as needing reseal under another binding")
	}

	// Legacy v2 with empty binding opens under a field binding.
	legacyV2, err := EncryptSecret(aead, "old-value")
	if err != nil {
		t.Fatal(err)
	}
	if dec, err := DecryptSecretBound(aead, legacyV2, "config:client_secret"); err != nil || dec != "old-value" {
		t.Fatalf("v2-empty fallback = %q, %v", dec, err)
	}
	if !SecretNeedsReseal(aead, legacyV2, "config:client_secret") {
		t.Fatal("v2-empty value not reported as needing reseal")
	}

	// Legacy v1 (nil AAD) opens under a field binding.
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	v1 := EncPrefix + base64.StdEncoding.EncodeToString(
		aead.Seal(nonce, nonce, []byte("v1-value"), nil))
	if dec, err := DecryptSecretBound(aead, v1, "config:totp_secret"); err != nil || dec != "v1-value" {
		t.Fatalf("v1 fallback = %q, %v", dec, err)
	}
	if !SecretNeedsReseal(aead, v1, "config:totp_secret") {
		t.Fatal("v1 value not reported as needing reseal")
	}

	// Legacy plaintext opens and needs reseal; empty needs nothing.
	if dec, err := DecryptSecretBound(aead, "plain-value", "config:client_secret"); err != nil || dec != "plain-value" {
		t.Fatalf("plaintext fallback = %q, %v", dec, err)
	}
	if !SecretNeedsReseal(aead, "plain-value", "config:client_secret") {
		t.Fatal("plaintext not reported as needing reseal")
	}
	if SecretNeedsReseal(aead, "", "config:client_secret") {
		t.Fatal("empty value reported as needing reseal")
	}
}

// Unknown versions of any magnitude are encrypted-but-unsupported,
// never plaintext.
func TestSecretUnknownVersionLarge(t *testing.T) {
	aead, _ := NewSecretAEAD("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	for _, stored := range []string{
		"enc:v0:AAAA", "enc:v3:AAAA", "enc:v1000:AAAA",
		"enc:v99999999999999999999999:AAAA",
	} {
		if !IsEncryptedSecret(stored) {
			t.Errorf("IsEncryptedSecret(%q) = false, want true", stored)
		}
		if _, err := DecryptSecret(aead, stored); err == nil {
			t.Errorf("DecryptSecret(%q) succeeded, want unsupported-version error", stored)
		}
		if _, err := DecryptSecretBound(aead, stored, "config:client_secret"); err == nil {
			t.Errorf("DecryptSecretBound(%q) succeeded, want unsupported-version error", stored)
		}
		if !SecretNeedsReseal(aead, stored, "config:client_secret") {
			t.Errorf("SecretNeedsReseal(%q) = false, want true", stored)
		}
	}
}
