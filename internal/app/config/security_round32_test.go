package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TRUST_CF_CONNECTING_IP parses strictly; invalid values abort.
func TestTrustCFConnectingIPEnv(t *testing.T) {
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0"}`
	t.Setenv("TRUST_CF_CONNECTING_IP", "1")
	cfg, err := Load(writeConfig(t, content))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.TrustCFConnectingIP() {
		t.Error("TRUST_CF_CONNECTING_IP=1: TrustCFConnectingIP false")
	}
	t.Setenv("TRUST_CF_CONNECTING_IP", "")
	cfg, err = Load(writeConfig(t, content))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TrustCFConnectingIP() {
		t.Error("unset: TrustCFConnectingIP true, want default off")
	}
	t.Setenv("TRUST_CF_CONNECTING_IP", "maybe")
	if _, err := Load(writeConfig(t, content)); err == nil ||
		!strings.Contains(err.Error(), "TRUST_CF_CONNECTING_IP") {
		t.Errorf("invalid value: err = %v, want named startup error", err)
	}
}

// Journal-pending blocks config persists fail-closed.
func TestJournalPendingBlocksPersist(t *testing.T) {
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"abc"}`
	cfg, err := Load(writeConfig(t, content))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.JournalPending() {
		t.Fatal("fresh config journal-pending")
	}
	cfg.MarkJournalPending()
	if !cfg.JournalPending() {
		t.Fatal("MarkJournalPending did not stick")
	}
	if _, err := cfg.BumpSessionVersion(); !errors.Is(err, ErrJournalPending) {
		t.Errorf("BumpSessionVersion while pending: err = %v, want ErrJournalPending", err)
	}
	s := cfg.SettingsSnapshot()
	s.RootFolderID = "xyz"
	if err := cfg.ApplySettings(s); !errors.Is(err, ErrJournalPending) {
		t.Errorf("ApplySettings while pending: err = %v, want ErrJournalPending", err)
	}
}

// Journal read cap + permission/shape checks at recovery.
func TestReadJournalFileGuards(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "oauth_config.json.import-journal")
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readJournalFile(path); err == nil ||
		!strings.Contains(err.Error(), "0600") {
		t.Errorf("0644 journal: err = %v, want permission refusal", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := readJournalFile(path); err != nil || string(data) != "{}" {
		t.Errorf("0600 journal: data=%q err=%v", data, err)
	}
	// Symlink refused.
	link := filepath.Join(dir, "link-journal")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readJournalFile(link); err == nil ||
		!strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("symlink journal: err = %v, want refusal", err)
	}
	// Oversize refused without reading it all.
	big := filepath.Join(dir, "big-journal")
	f, err := os.OpenFile(big, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxImportJournalBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := readJournalFile(big); err == nil ||
		!strings.Contains(err.Error(), "cap") {
		t.Errorf("oversize journal: err = %v, want cap refusal", err)
	}
	if _, err := readJournalFile(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
		t.Errorf("missing journal: err = %v, want IsNotExist preserved", err)
	}
}

// A journal that landed but whose directory fsync failed is
// reported as ErrImportJournalExists, never a clean abort.
// (Exercised via the marker contract instead where fsync
// failure cannot be injected portably: an existing committed
// marker makes MarkCommitted idempotent-success, and Clear
// after it succeeds.)
func TestMarkCommittedIdempotentWithExistingMarker(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "oauth_config.json")
	credDir := filepath.Join(dir, "credentials")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	j := &ImportJournal{
		ConfigPath:     cfgPath,
		ConfigExists:   true,
		Config:         []byte("{}"),
		TokensPath:     filepath.Join(credDir, "oauth_tokens.json"),
		CredentialsDir: credDir,
	}
	if err := WriteImportJournal(j); err != nil {
		t.Fatal(err)
	}
	if err := j.MarkCommitted(); err != nil {
		t.Fatal(err)
	}
	if err := j.MarkCommitted(); err != nil {
		t.Errorf("second MarkCommitted: %v, want idempotent nil", err)
	}
	if err := j.Clear(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(ImportJournalPath(cfgPath)); !os.IsNotExist(err) {
		t.Errorf("journal remains after Clear: %v", err)
	}
}

func TestIsReservedExampleHost(t *testing.T) {
	for _, host := range []string{
		"example.com", "api.example.com", "EXAMPLE.ORG",
		"panel.example.net:8443", "foo.example", "example",
	} {
		if !IsReservedExampleHost(host) {
			t.Errorf("IsReservedExampleHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{
		"vault.test", "example.com.evil.test", "notexample.com",
		"examplex.com", "localhost", "127.0.0.1",
	} {
		if IsReservedExampleHost(host) {
			t.Errorf("IsReservedExampleHost(%q) = true, want false", host)
		}
	}
}
