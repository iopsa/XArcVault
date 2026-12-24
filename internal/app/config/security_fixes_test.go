package config

import (
	"os"
	"strings"
	"testing"

	"drivestash/internal/app/crypto"
)

// #16: a short stored secret_key fails load loudly with the
// set-password recovery spelled out, and that recovery works:
// LoadRecovery loads it and SetAdminPassword rotates the key.
func TestShortSecretKeyFailsLoadAndRecoveryRotates(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"short","token_encryption_key":"test-token-key-0123456789abcdef0","admin_username":"admin"}`)
	if _, err := Load(path); err == nil ||
		!strings.Contains(err.Error(), "too short") ||
		!strings.Contains(err.Error(), "set-password") {
		t.Fatalf("Load short secret_key err = %v, want loud set-password guidance", err)
	}
	cfg, err := LoadRecovery(path)
	if err != nil {
		t.Fatalf("LoadRecovery short secret_key: %v", err)
	}
	hash, err := crypto.HashPassword("recovered-password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.SetAdminPassword(hash, false, false); err != nil {
		t.Fatalf("SetAdminPassword recovery: %v", err)
	}
	if len(cfg.SecretKey()) < 32 || cfg.SecretKey() == "short" {
		t.Fatalf("secret_key not rotated by recovery: %q", cfg.SecretKey())
	}
	cfg2, err := Load(path)
	if err != nil {
		t.Fatalf("Load after recovery: %v", err)
	}
	if !crypto.CompareHashPassword(cfg2.AdminPasswordHash(), "recovered-password") {
		t.Fatal("recovered password does not verify after reload")
	}
}

// #17: persisting over a config with duplicate or invalid-UTF-8
// keys (any depth) refuses loudly and leaves the file untouched,
// instead of collapsing/renaming entries through the map decode.
func TestPersistRefusesDuplicateAndInvalidUTF8Keys(t *testing.T) {
	cases := map[string]string{
		"duplicate top-level": `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","extra":1,"extra":2}`,
		"duplicate nested":    `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","future":{"x":1,"x":2}}`,
		"invalid utf8 key":    "{\"secret_key\":\"test-secret-key-0123456789abcdef\",\"token_encryption_key\":\"test-token-key-0123456789abcdef0\",\"extra\xff\":1}",
		"surrogate key":       `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","\ud800":1}`,
		"duplicate revoked":   `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","revoked_jtis":{"j":9999999999,"j":0}}`,
		"escaped duplicate":   `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","extra":1,"extr\u0061":2}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := writeConfig(t, content)
			cfg, err := Load(path)
			if err != nil {
				t.Fatalf("Load (tolerant) failed: %v", err)
			}
			before, _ := os.ReadFile(path)
			if _, err := cfg.BumpSessionVersion(); err == nil {
				t.Fatal("persist over defective keys succeeded")
			} else if !strings.Contains(err.Error(), "refusing to persist") {
				t.Fatalf("persist error not loud/clear: %v", err)
			}
			after, _ := os.ReadFile(path)
			if string(before) != string(after) {
				t.Fatalf("config file rewritten despite refusal:\nbefore %s\nafter %s", before, after)
			}
		})
	}
	// A literal U+FFFD key is fine and persists.
	path := writeConfig(t, "{\"secret_key\":\"test-secret-key-0123456789abcdef\",\"token_encryption_key\":\"test-token-key-0123456789abcdef0\",\"extra\ufffd\":1}")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.BumpSessionVersion(); err != nil {
		t.Fatalf("persist with literal U+FFFD key: %v", err)
	}
}
