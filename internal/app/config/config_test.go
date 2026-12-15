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

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	path := filepath.Join(dir, "oauth_config.json")
	if content != "" {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestLoadCorruptConfigFails(t *testing.T) {
	path := writeConfig(t, "{not json")
	if _, err := Load(path); err == nil {
		t.Fatal("Load(corrupt config) succeeded, want fail-fast error")
	}
}

func TestLoadMissingConfigCreatesSecretsAndKeepsDefaults(t *testing.T) {
	path := writeConfig(t, "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminUsername() != "admin" {
		t.Fatalf("AdminUsername() = %q, want default admin", cfg.AdminUsername())
	}
	if cfg.SecretKey() == "" || cfg.SecretKey() == "SUPER_SECRET_SECURITY_KEY_CHANGE_ME" {
		t.Fatal("secret key was not generated")
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("config file was not created: %v", err)
	}
	if !strings.Contains(string(stored), "secret_key") ||
		!strings.Contains(string(stored), "token_encryption_key") {
		t.Fatalf("generated secrets not persisted: %s", stored)
	}
	// A second Load reads the persisted keys back instead of rotating them.
	cfg2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.SecretKey() != cfg.SecretKey() {
		t.Fatal("secret key rotated across loads")
	}
}

func TestLoadUnwritableConfigFails(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	// Parent directory does not exist, so generated secrets cannot persist.
	path := filepath.Join(dir, "missing", "oauth_config.json")
	if _, err := Load(path); err == nil {
		t.Fatal("Load(unwritable config) succeeded, want fail-fast error")
	}
}

func TestLoadCorruptSessionVersionFails(t *testing.T) {
	for name, content := range map[string]string{
		"string garbage": `{"secret_key":"k","token_encryption_key":"t","session_version":"abc"}`,
		"negative":       `{"secret_key":"k","token_encryption_key":"t","session_version":-1}`,
		"float":          `{"secret_key":"k","token_encryption_key":"t","session_version":1.5}`,
		"bool":           `{"secret_key":"k","token_encryption_key":"t","session_version":true}`,
	} {
		path := writeConfig(t, content)
		if _, err := Load(path); err == nil {
			t.Errorf("%s: Load succeeded, want fail-fast error", name)
		}
	}
	path := writeConfig(t, `{"secret_key":"k","token_encryption_key":"t","session_version":3}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SessionVersion() != 3 {
		t.Fatalf("SessionVersion() = %d, want 3", cfg.SessionVersion())
	}
}

func TestConsumeTOTPCounterReplay(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k","token_encryption_key":"t"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.SetTOTPSecretWithCounter("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 100); err != nil {
		t.Fatal(err)
	}
	if cfg.ConsumeTOTPCounter(100) {
		t.Fatal("enrollment counter replayed")
	}
	if cfg.ConsumeTOTPCounter(99) {
		t.Fatal("older counter accepted")
	}
	if !cfg.ConsumeTOTPCounter(101) {
		t.Fatal("fresh counter rejected")
	}
	if cfg.ConsumeTOTPCounter(101) {
		t.Fatal("same counter accepted twice")
	}
	// Persisted across reload.
	cfg2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.ConsumeTOTPCounter(101) {
		t.Fatal("replay accepted after reload")
	}
}
