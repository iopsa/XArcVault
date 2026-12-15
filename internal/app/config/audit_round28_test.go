package config

import (
	"path/filepath"
	"strings"
	"testing"
)

// Round 28 (Low): U+FEFF padding was stripped from BACKEND_URL /
// AUTH_URL (round 27) but not from any other environment
// variable. A FEFF-only PORT/BIND_ADDR/APP_DOMAIN or
// ADMIN_DOMAIN_ONLY/ACCOUNT_STORAGE_CAP_BYTES/MAX_UPLOAD_BYTES
// bricked startup instead of counting as unset like a
// whitespace-only value, FEFF-padded values were rejected, and a
// FEFF-only BASE_DIR/CREDENTIALS_DIR/UPLOAD_TMP_DIR pointed at a
// directory literally named U+FEFF. Every non-secret env
// consumer now goes through TrimIdentifier; the secret
// TOKEN_ENCRYPTION_KEY value stays verbatim (only its emptiness
// test trims).

const round28ConfigJSON = `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0"}`

// round28Load loads a fresh config with every env override first
// cleared, then the given ones applied (after writeConfig, so
// path vars can be overridden too).
func round28Load(t *testing.T, env map[string]string) *Config {
	t.Helper()
	path := writeConfig(t, round28ConfigJSON)
	for _, name := range []string{
		"PORT", "BIND_ADDR", "APP_DOMAIN", "ADMIN_DOMAIN_ONLY",
		"ACCOUNT_STORAGE_CAP_BYTES", "MAX_UPLOAD_BYTES",
		"BACKEND_URL", "AUTH_URL", "TOKEN_ENCRYPTION_KEY",
		"UPLOAD_TMP_DIR",
	} {
		t.Setenv(name, "")
	}
	for name, value := range env {
		t.Setenv(name, value)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load with env %q: %v", env, err)
	}
	return cfg
}

func TestFEFFOnlyEnvVarsCountAsUnset(t *testing.T) {
	feffOnly := map[string]string{}
	for _, name := range []string{
		"PORT", "BIND_ADDR", "APP_DOMAIN", "ADMIN_DOMAIN_ONLY",
		"ACCOUNT_STORAGE_CAP_BYTES", "MAX_UPLOAD_BYTES",
		"BACKEND_URL", "AUTH_URL", "TOKEN_ENCRYPTION_KEY",
		"BASE_DIR", "CREDENTIALS_DIR", "UPLOAD_TMP_DIR",
	} {
		feffOnly[name] = " \uFEFF "
	}
	cfg := round28Load(t, feffOnly)
	if got := cfg.Port(); got != "3098" {
		t.Errorf("Port = %q, want default 3098", got)
	}
	if got := cfg.BindAddr(); got != "127.0.0.1" {
		t.Errorf("BindAddr = %q, want default 127.0.0.1", got)
	}
	if got := cfg.AppDomain(); got != "example.com" {
		t.Errorf("AppDomain = %q, want default example.com", got)
	}
	if cfg.AdminDomainOnly() {
		t.Error("AdminDomainOnly = true, want default false")
	}
	if got := cfg.AccountStorageCapBytes(); got != 13*1024*1024*1024 {
		t.Errorf("AccountStorageCapBytes = %d, want default 13 GiB", got)
	}
	if got := cfg.MaxUploadBytes(); got != 16*1024*1024*1024 {
		t.Errorf("MaxUploadBytes = %d, want default 16 GiB", got)
	}
	if got := cfg.BackendURL(); got != "" {
		t.Errorf("BackendURL = %q, want unset", got)
	}
	if got := cfg.AuthURL(); got != "" {
		t.Errorf("AuthURL = %q, want unset", got)
	}
	if got := cfg.UploadTmpDir(); got != "/tmp" {
		t.Errorf("UploadTmpDir = %q, want default /tmp", got)
	}
	if strings.Contains(cfg.BaseDir(), "\uFEFF") || cfg.BaseDir() == "" {
		t.Errorf("BaseDir = %q, want the non-FEFF fallback", cfg.BaseDir())
	}
	if want := filepath.Join(cfg.BaseDir(), "credentials"); cfg.CredentialsDir() != want {
		t.Errorf("CredentialsDir = %q, want default %q", cfg.CredentialsDir(), want)
	}
	// The secret falls back to the file key, not a FEFF key.
	if got := cfg.TokenKey(); got != "test-token-key-0123456789abcdef0" {
		t.Errorf("TokenKey = %q, want the config file key", got)
	}
	if cfg.TokenKeyFromEnv() {
		t.Error("TokenKeyFromEnv = true for a FEFF-only secret, want false")
	}
	if locked := cfg.EnvLockedKeys(); len(locked) != 0 {
		t.Errorf("EnvLockedKeys = %v, want none for FEFF-only values", locked)
	}
}

func TestFEFFPaddedEnvVarsWork(t *testing.T) {
	dir := t.TempDir()
	creds := filepath.Join(dir, "creds")
	uploadTmp := filepath.Join(dir, "upload-tmp")
	cfg := round28Load(t, map[string]string{
		"PORT":                      "\uFEFF 3100 \uFEFF",
		"BIND_ADDR":                 " \uFEFF127.0.0.2\uFEFF ",
		"APP_DOMAIN":                "\uFEFFFuture.Example.com\uFEFF",
		"ADMIN_DOMAIN_ONLY":         "\uFEFF true \uFEFF",
		"ACCOUNT_STORAGE_CAP_BYTES": " \uFEFF12345\uFEFF ",
		"MAX_UPLOAD_BYTES":          "\uFEFF999\uFEFF",
		"BACKEND_URL":               "\uFEFFhttps://api.example.com\uFEFF",
		"AUTH_URL":                  " \uFEFFhttps://auth.example.com\uFEFF ",
		"BASE_DIR":                  "\uFEFF" + dir + " ",
		"CREDENTIALS_DIR":           " " + creds + "\uFEFF",
		"UPLOAD_TMP_DIR":            "\uFEFF" + uploadTmp + "\uFEFF",
	})
	if got := cfg.Port(); got != "3100" {
		t.Errorf("Port = %q, want 3100", got)
	}
	if got := cfg.BindAddr(); got != "127.0.0.2" {
		t.Errorf("BindAddr = %q, want 127.0.0.2", got)
	}
	if got := cfg.AppDomain(); got != "future.example.com" {
		t.Errorf("AppDomain = %q, want future.example.com", got)
	}
	if !cfg.AdminDomainOnly() {
		t.Error("AdminDomainOnly = false, want true")
	}
	if got := cfg.AccountStorageCapBytes(); got != 12345 {
		t.Errorf("AccountStorageCapBytes = %d, want 12345", got)
	}
	if got := cfg.MaxUploadBytes(); got != 999 {
		t.Errorf("MaxUploadBytes = %d, want 999", got)
	}
	if got := cfg.BackendURL(); got != "https://api.example.com" {
		t.Errorf("BackendURL = %q, want FEFF-trimmed canonical", got)
	}
	if got := cfg.AuthURL(); got != "https://auth.example.com" {
		t.Errorf("AuthURL = %q, want FEFF-trimmed canonical", got)
	}
	if got := cfg.BaseDir(); got != dir {
		t.Errorf("BaseDir = %q, want %q", got, dir)
	}
	if got := cfg.CredentialsDir(); got != creds {
		t.Errorf("CredentialsDir = %q, want %q", got, creds)
	}
	if got := cfg.UploadTmpDir(); got != uploadTmp {
		t.Errorf("UploadTmpDir = %q, want %q", got, uploadTmp)
	}
}

// Round 28: internal FEFF is not padding — it still fails loudly
// for the validated variables instead of being silently removed.
func TestInternalFEFFEnvVarsStillRejected(t *testing.T) {
	for name, value := range map[string]string{
		"PORT":                      "31\uFEFF00",
		"BIND_ADDR":                 "127.0.0.\uFEFF1",
		"APP_DOMAIN":                "exa\uFEFFmple.com",
		"ADMIN_DOMAIN_ONLY":         "tr\uFEFFue",
		"ACCOUNT_STORAGE_CAP_BYTES": "12\uFEFF345",
		"MAX_UPLOAD_BYTES":          "9\uFEFF99",
	} {
		path := writeConfig(t, round28ConfigJSON)
		t.Setenv(name, value)
		if _, err := Load(path); err == nil {
			t.Errorf("%s=%q: Load succeeded, want startup error", name, value)
		}
	}
}

// Round 28: the secret env value is never trimmed — FEFF/space
// padding is part of the key and reaches TokenKey verbatim.
func TestTokenEncryptionKeyEnvVerbatim(t *testing.T) {
	secret := "\uFEFF env-token-key-0123456789abcdef \uFEFF"
	cfg := round28Load(t, map[string]string{"TOKEN_ENCRYPTION_KEY": secret})
	if got := cfg.TokenKey(); got != secret {
		t.Errorf("TokenKey = %q, want verbatim %q", got, secret)
	}
	if !cfg.TokenKeyFromEnv() {
		t.Error("TokenKeyFromEnv = false, want true")
	}
}
