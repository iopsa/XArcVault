package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClientSecretEncryptedAtRest(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "oauth_config.json")
	raw := map[string]interface{}{
		"secret_key":           "test-secret-key",
		"token_encryption_key": "test-token-key",
		"client_id":            "abc.apps.googleusercontent.com",
		"client_secret":        "GOCSPX-plaintext",
		"redirect_uri":         "https://example.com/api/auth/google/callback",
		"root_folder_id":       "folder-id",
	}
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.ClientSecret(); got != "GOCSPX-plaintext" {
		t.Fatalf("ClientSecret() = %q, want plaintext", got)
	}

	// The stored file must not contain the plaintext secret.
	stored, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), "GOCSPX-plaintext") {
		t.Fatalf("client_secret stored in plaintext: %s", stored)
	}
	if !strings.Contains(string(stored), "enc:v1:") {
		t.Fatalf("client_secret not encrypted: %s", stored)
	}

	// Applying new credentials keeps the file encrypted and live in memory.
	if err := cfg.ApplyOAuthCredentials("new.apps.googleusercontent.com", "GOCSPX-new", "https://example.com/cb"); err != nil {
		t.Fatal(err)
	}
	if got := cfg.ClientSecret(); got != "GOCSPX-new" {
		t.Fatalf("ClientSecret() after apply = %q", got)
	}
	stored, err = os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), "GOCSPX-new") {
		t.Fatalf("new client_secret stored in plaintext: %s", stored)
	}

	// An empty secret keeps the stored one.
	if err := cfg.ApplyOAuthCredentials("other.apps.googleusercontent.com", "", "https://example.com/cb"); err != nil {
		t.Fatal(err)
	}
	if got := cfg.ClientSecret(); got != "GOCSPX-new" {
		t.Fatalf("empty secret should keep the stored one, got %q", got)
	}
}
