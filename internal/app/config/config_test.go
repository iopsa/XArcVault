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
		"secret_key":           "test-secret-key-0123456789abcdef",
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
		"string garbage": `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t","session_version":"abc"}`,
		"negative":       `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t","session_version":-1}`,
		"bool":           `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t","session_version":true}`,
		"above bound":    `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t","session_version":2147483648}`,
	} {
		path := writeConfig(t, content)
		if _, err := Load(path); err == nil {
			t.Errorf("%s: Load succeeded, want fail-fast error", name)
		}
	}
	// A legacy fractional session_version is migrated (rounded) with a
	// warning, not fatal.
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t","session_version":1.5}`)
	cfgF, err := Load(path)
	if err != nil {
		t.Fatalf("fractional session_version: %v", err)
	}
	if cfgF.SessionVersion() != 2 || len(cfgF.Warnings()) == 0 {
		t.Fatalf("fractional sv migrated to %d warnings=%v, want 2 with warning", cfgF.SessionVersion(), cfgF.Warnings())
	}
	path = writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t","session_version":3}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SessionVersion() != 3 {
		t.Fatalf("SessionVersion() = %d, want 3", cfg.SessionVersion())
	}
}

func TestConsumeTOTPCounterReplay(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.SetTOTPSecretWithCounter("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 100); err != nil {
		t.Fatal(err)
	}
	if cfg.ConsumeTOTPCounter(100, TOTPSecretHash("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")) {
		t.Fatal("enrollment counter replayed")
	}
	if cfg.ConsumeTOTPCounter(99, TOTPSecretHash("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")) {
		t.Fatal("older counter accepted")
	}
	if !cfg.ConsumeTOTPCounter(101, TOTPSecretHash("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")) {
		t.Fatal("fresh counter rejected")
	}
	if cfg.ConsumeTOTPCounter(101, TOTPSecretHash("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")) {
		t.Fatal("same counter accepted twice")
	}
	// Persisted across reload.
	cfg2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.ConsumeTOTPCounter(101, TOTPSecretHash("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")) {
		t.Fatal("replay accepted after reload")
	}
}

func TestLoadStrictDoesNotMint(t *testing.T) {
	// Legacy config without token_encryption_key: strict trial load
	// fails and leaves the file byte-identical (no minted key).
	content := `{"secret_key":"legacy-secret-key-0123456789abcdef"}`
	path := writeConfig(t, content)
	if _, err := LoadStrict(path); err == nil {
		t.Fatal("LoadStrict without token key succeeded")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != content {
		t.Fatalf("LoadStrict modified the file: %s", raw)
	}
	// With both keys it loads and still writes nothing.
	content = `{"secret_key":"legacy-secret-key-0123456789abcdef","token_encryption_key":"legacy-token-key-0123456789abcdef"}`
	path = writeConfig(t, content)
	if _, err := LoadStrict(path); err != nil {
		t.Fatalf("LoadStrict valid config: %v", err)
	}
	raw, _ = os.ReadFile(path)
	if string(raw) != content {
		t.Fatalf("LoadStrict modified valid file: %s", raw)
	}
}

func TestEnvPrecedenceAndNonPersistence(t *testing.T) {
	t.Setenv("ADMIN_DOMAIN_ONLY", "true")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "env-token-key-0123456789abcdef00")
	path := writeConfig(t, `{"secret_key":"file-secret-key-0123456789abcdef0","admin_domain_only":false}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AdminDomainOnly() {
		t.Fatal("ADMIN_DOMAIN_ONLY env did not win over file")
	}
	if cfg.TokenKey() != "env-token-key-0123456789abcdef00" || !cfg.TokenKeyFromEnv() {
		t.Fatal("env token key not effective")
	}
	// Persisting settings must not write env values into the file.
	s := cfg.SettingsSnapshot()
	s.RootFolderID = "newroot"
	if err := cfg.ApplySettings(s); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "env-token-key") {
		t.Fatalf("env token key persisted to file: %s", raw)
	}
	if strings.Contains(string(raw), `"admin_domain_only": true`) {
		t.Fatalf("env admin_domain_only persisted to file: %s", raw)
	}
	if !cfg.AdminDomainOnly() {
		t.Fatal("env admin_domain_only lost after settings apply")
	}
}

func TestLoadTypeConfusedAndUnknownKeys(t *testing.T) {
	for name, content := range map[string]string{
		"admin_domain object": `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t","admin_domain_only":{}}`,
		"top level array":     `[]`,
		"top level null":      `null`,
	} {
		path := writeConfig(t, content)
		if _, err := Load(path); err == nil {
			t.Errorf("%s: Load succeeded, want type error", name)
		}
	}
	// Unknown keys with big integers round-trip exactly (UseNumber).
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t","public_share":9007199254740993}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.SettingsSnapshot()
	s.RootFolderID = "root2"
	if err := cfg.ApplySettings(s); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "9007199254740993") {
		t.Fatalf("unknown big-integer key mangled: %s", raw)
	}
}

func TestClientSecretEncPrefixPlaintextRoundTrip(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// A plaintext secret that itself starts with enc:v1: must be sealed
	// as plaintext, not stored as-is.
	if err := cfg.ApplyOAuthCredentials("x.apps.googleusercontent.com", "enc:v1:not-actually-ciphertext", "https://example.com/cb"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "not-actually-ciphertext") {
		t.Fatalf("enc:v1:-prefixed plaintext stored as-is: %s", raw)
	}
	cfg2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.ClientSecret() != "enc:v1:not-actually-ciphertext" {
		t.Fatalf("round trip = %q", cfg2.ClientSecret())
	}
}

func TestApplySettingsCASAndTOTPAtomic(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t","admin_username":"admin"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	prev := cfg.SettingsSnapshot()
	next := prev
	next.RootFolderID = "root-a"
	if _, err := cfg.ApplySettingsCAS(prev, next, false); err != nil {
		t.Fatal(err)
	}
	// Replaying the stale snapshot is a lost-update conflict.
	stale := prev
	stale.RootFolderID = "root-b"
	if _, err := cfg.ApplySettingsCAS(prev, stale, false); err != ErrSettingsConflict {
		t.Fatalf("stale CAS: err=%v, want ErrSettingsConflict", err)
	}
	if cfg.RootFolderID() != "root-a" {
		t.Fatalf("lost update overwrote root: %q", cfg.RootFolderID())
	}
	// Credential bump in the same persist.
	prev = cfg.SettingsSnapshot()
	next = prev
	next.AdminPasswordHash = "$2a$10$abcdefghijklmnopqrstuuVZp6FqJ0J0J0J0J0J0J0J0J0J0J0J0J0J0"
	sv, err := cfg.ApplySettingsCAS(prev, next, true)
	if err != nil || sv != 1 || cfg.SessionVersion() != 1 {
		t.Fatalf("CAS+bump: sv=%d err=%v", sv, err)
	}
	// TOTP enable/disable are atomic check-and-set with sv bump.
	if _, err := cfg.EnableTOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 100); err != nil {
		t.Fatal(err)
	}
	if cfg.SessionVersion() != 2 {
		t.Fatal("EnableTOTP did not bump sv")
	}
	if _, err := cfg.EnableTOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 101); err != ErrTOTPAlreadyEnabled {
		t.Fatalf("second EnableTOTP: err=%v", err)
	}
	if _, err := cfg.DisableTOTP(); err != nil {
		t.Fatal(err)
	}
	if cfg.SessionVersion() != 3 || cfg.TOTPSecret() != "" {
		t.Fatal("DisableTOTP did not bump sv / clear secret")
	}
	if _, err := cfg.DisableTOTP(); err != ErrTOTPNotEnabled {
		t.Fatalf("second DisableTOTP: err=%v", err)
	}
}
