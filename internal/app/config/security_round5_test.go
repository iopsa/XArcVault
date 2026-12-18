package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 5 H1: the committed marker counts only when durable —
// a regular file whose entry is fsynced. A directory (or any
// non-regular file) at the marker path proves nothing.
func TestImportJournalMarkerDurableRequiresRegularFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "oauth_config.json")
	if ImportJournalMarkerDurable(cfgPath) {
		t.Fatal("absent marker reported durable")
	}
	marker := ImportJournalCommittedMarkerPath(cfgPath)
	if err := os.Mkdir(marker, 0o700); err != nil {
		t.Fatal(err)
	}
	if ImportJournalMarkerDurable(cfgPath) {
		t.Fatal("directory marker reported durable")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("committed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !ImportJournalMarkerDurable(cfgPath) {
		t.Fatal("regular marker not reported durable")
	}
}

// Round 5 M5: startup cleanup failure (committed journal, .bak
// cannot be removed) surfaces as journalCleanupPending on the
// loaded config instead of being log-only.
func TestStartupCleanupFailureSetsCleanupPending(t *testing.T) {
	dir := t.TempDir()
	credDir := filepath.Join(dir, "credentials")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", credDir)
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfgPath := filepath.Join(dir, "oauth_config.json")
	if err := os.WriteFile(cfgPath, []byte(journalTestNewConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	// Non-empty directory at the .bak path: removal fails.
	bakDir := cfgPath + ".bak"
	if err := os.MkdirAll(bakDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bakDir, "stuck"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	journal := &ImportJournal{
		ConfigPath:     cfgPath,
		ConfigExists:   true,
		Config:         []byte(journalTestPrevConfig),
		TokensPath:     filepath.Join(credDir, "oauth_tokens.json"),
		CredentialsDir: credDir,
	}
	if err := WriteImportJournal(journal); err != nil {
		t.Fatal(err)
	}
	if err := journal.MarkCommitted(); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.JournalCleanupPending() {
		t.Fatal("startup cleanup failure did not set cleanup-pending")
	}
	if cfg.JournalPending() {
		t.Fatal("committed cleanup failure must not lock mutations")
	}
}

// Round 5 M4: numeric/bool stored secrets are resealed (or
// migrated to string form) on load instead of staying plaintext
// in the file forever.
func TestNumericBoolSecretsResealedOnLoad(t *testing.T) {
	hash := mustHash(t, "a-real-password-123")
	content := `{"secret_key":1234567890123456789012345678901234567890,"token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"abc","admin_password_hash":"` + hash + `","client_secret":98765432109876543210,"totp_secret":true,"totp_enabled":false}`
	path := writeConfig(t, content)
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SettingsSnapshot().ClientSecret != "98765432109876543210" {
		t.Fatalf("client secret = %q, want migrated value", cfg.SettingsSnapshot().ClientSecret)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if strings.Contains(s, "98765432109876543210") && !strings.Contains(s, "enc:") {
		t.Fatalf("numeric client_secret left plaintext:\n%s", s)
	}
	if !strings.Contains(s, `"client_secret": "enc:`) {
		t.Fatalf("client_secret not resealed:\n%s", s)
	}
	if strings.Contains(s, `"totp_secret": true`) {
		t.Fatalf("bool totp_secret left in file:\n%s", s)
	}
	if !strings.Contains(s, `"secret_key": "1234567890123456789012345678901234567890"`) {
		t.Fatalf("secret_key not migrated to string:\n%s", s)
	}
	// Reload keeps working with the resealed values.
	cfg2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.SettingsSnapshot().ClientSecret != "98765432109876543210" {
		t.Fatal("resealed client secret does not round-trip")
	}
}

// Round 5 perf: a no-op persist does not rewrite the file
// (ciphertext reuse makes the canonical form identical), and
// batch revocation persists once for many JTIs.
func TestNoOpPersistSkipsRewrite(t *testing.T) {
	hash := mustHash(t, "a-real-password-123")
	path := writeConfig(t, configWithHash(hash))
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	infoBefore, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplySettings(cfg.SettingsSnapshot()); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	infoAfter, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) || !infoBefore.ModTime().Equal(infoAfter.ModTime()) {
		t.Fatal("no-op settings save rewrote the config file")
	}
}
