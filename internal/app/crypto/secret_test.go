package crypto

import (
	"strings"
	"testing"
)

func TestSecretRoundtrip(t *testing.T) {
	aead, err := NewSecretAEAD("test-key")
	if err != nil {
		t.Fatal(err)
	}
	plain := "GOCSPX-secret-value"
	enc, err := EncryptSecret(aead, plain)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, EncPrefixV2) || !IsEncryptedSecret(enc) {
		t.Fatalf("encrypted value missing v2 prefix: %q", enc)
	}
	if strings.Contains(enc, plain) {
		t.Fatalf("encrypted value contains plaintext: %q", enc)
	}
	dec, err := DecryptSecret(aead, enc)
	if err != nil {
		t.Fatal(err)
	}
	if dec != plain {
		t.Fatalf("roundtrip = %q, want %q", dec, plain)
	}
}

func TestSecretEmptyStaysEmpty(t *testing.T) {
	aead, err := NewSecretAEAD("test-key")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := EncryptSecret(aead, "")
	if err != nil || enc != "" {
		t.Fatalf("empty secret = %q, %v", enc, err)
	}
	dec, err := DecryptSecret(aead, "")
	if err != nil || dec != "" {
		t.Fatalf("empty stored = %q, %v", dec, err)
	}
}

func TestSecretLegacyPlaintext(t *testing.T) {
	aead, err := NewSecretAEAD("test-key")
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecryptSecret(aead, "legacy-plaintext")
	if err != nil || dec != "legacy-plaintext" {
		t.Fatalf("legacy plaintext = %q, %v", dec, err)
	}
}

func TestSecretWrongKeyFails(t *testing.T) {
	aead, _ := NewSecretAEAD("key-a")
	enc, err := EncryptSecret(aead, "secret")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewSecretAEAD("key-b")
	if _, err := DecryptSecret(other, enc); err == nil {
		t.Fatal("decrypting with the wrong key should fail")
	}
}

func TestNewSecretAEADRequiresKey(t *testing.T) {
	if _, err := NewSecretAEAD(""); err == nil {
		t.Fatal("expected an error for an empty key")
	}
}
