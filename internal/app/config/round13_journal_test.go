package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func round13Journal(t *testing.T) (*ImportJournal, string, string) {
	t.Helper()
	dir := t.TempDir()
	credDir := filepath.Join(dir, "credentials")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &ImportJournal{
		ConfigPath:             filepath.Join(dir, "oauth_config.json"),
		ConfigExists:           true,
		Config:                 []byte(`{"secret_key":"x"}`),
		TokensPath:             filepath.Join(credDir, "oauth_tokens.json"),
		TokensExists:           true,
		Tokens:                 []byte(`{}`),
		CredentialsDir:         credDir,
		ServiceAccountsManaged: true,
		ServiceAccounts:        map[string][]byte{},
	}, dir, credDir
}

// Round 13 M4: full journal validation (not just size) is
// available pre-consume, and every predictable failure names
// the problem file with the fix.
func TestValidateImportJournalFull(t *testing.T) {
	sa := []byte(`{"type":"service_account"}`)

	journal, _, _ := round13Journal(t)
	journal.ServiceAccounts = map[string][]byte{"SA.json": sa, "sa.json": sa}
	if err := ValidateImportJournal(journal); err == nil ||
		!strings.Contains(err.Error(), `"SA.json"`) ||
		!strings.Contains(err.Error(), `"sa.json"`) ||
		!strings.Contains(err.Error(), "rename or remove") {
		t.Fatalf("folded-duplicate prev state: err = %v", err)
	}

	journal, _, _ = round13Journal(t)
	journal.ServiceAccounts = map[string][]byte{"sa-\xff.json": sa}
	if err := ValidateImportJournal(journal); err == nil ||
		!strings.Contains(err.Error(), `\xff`) ||
		!strings.Contains(err.Error(), "rename") {
		t.Fatalf("non-UTF8 prev name: err = %v", err)
	}

	journal, _, _ = round13Journal(t)
	journal.Tokens = nil // exists but empty
	if err := ValidateImportJournal(journal); err == nil ||
		!strings.Contains(err.Error(), "oauth_tokens.json") ||
		!strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty token store: err = %v", err)
	}

	journal, _, _ = round13Journal(t)
	journal.Config = nil
	if err := ValidateImportJournal(journal); err == nil ||
		!strings.Contains(err.Error(), "oauth_config.json") {
		t.Fatalf("empty config: err = %v", err)
	}

	journal, _, _ = round13Journal(t)
	journal.ServiceAccounts = map[string][]byte{"notes.json": []byte(`{"hello":1}`)}
	if err := ValidateImportJournal(journal); err == nil ||
		!strings.Contains(err.Error(), `"notes.json"`) {
		t.Fatalf("non-SA payload: err = %v", err)
	}

	// A valid journal passes and is not mutated by validation.
	journal, _, _ = round13Journal(t)
	journal.ServiceAccounts = map[string][]byte{"sa.json": sa}
	if err := ValidateImportJournal(journal); err != nil {
		t.Fatalf("valid journal: %v", err)
	}
	if journal.Version != 0 || journal.Phase != "" {
		t.Fatalf("validation mutated journal: %+v", journal)
	}
}

// The size bounds must bracket the exact marshaled size, so the
// cheap precheck never refuses a journal that fits nor passes
// one that does not.
func TestJournalSizeBoundsBracketMarshal(t *testing.T) {
	journal, _, _ := round13Journal(t)
	journal.Version, journal.Phase = 1, ImportJournalPrepared
	journal.ServiceAccounts = map[string][]byte{
		"sa.json":    []byte(`{"type":"service_account","private_key":"` + strings.Repeat("A", 1700) + `"}`),
		"café.json":  []byte(`{"type":"service_account"}`),
		"weird.json": []byte(strings.Repeat("\x00\xff", 500)),
	}
	data, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	lower, upper := journal.journalSizeBounds()
	if lower > int64(len(data)+1) || upper < int64(len(data)+1) {
		t.Fatalf("bounds [%d,%d] do not bracket marshaled %d", lower, upper, len(data)+1)
	}
	// Oversized by lower bound: refused without marshaling
	// (the error reports the bound, and WriteImportJournal
	// writes nothing).
	journal.ServiceAccounts = map[string][]byte{}
	journal.Config = make([]byte, 49<<20)
	if err := ValidateImportJournal(journal); !errors.Is(err, ErrImportJournalTooLarge) {
		t.Fatalf("oversized ValidateImportJournal = %v", err)
	}
	if _, err := journal.marshalCapped(); !errors.Is(err, ErrImportJournalTooLarge) {
		t.Fatalf("oversized marshalCapped = %v", err)
	}
}

// Stale journal temps (crash mid-journal-write) are cleaned at
// recovery; other files, including look-alike user temps, stay.
func TestCleanupStaleImportJournalTemps(t *testing.T) {
	_, dir, _ := round13Journal(t)
	cfgPath := filepath.Join(dir, "oauth_config.json")
	stale := filepath.Join(dir, ".oauth_config.json.import-journal.tmp-AbC123")
	keep := []string{
		filepath.Join(dir, ".notes.tmp-1"),
		filepath.Join(dir, ".oauth_config.json.import-journal.tmp-not_ours!"),
		filepath.Join(dir, ".oauth_config.json.tmp-AbC123"),
		ImportJournalPath(cfgPath),
	}
	for _, path := range append([]string{stale}, keep...) {
		if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cleanupStaleImportJournalTemps(cfgPath)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale journal temp survived (err=%v)", err)
	}
	for _, path := range keep {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("kept file %s removed: %v", path, err)
		}
	}
	// A successful journal write leaves no temp behind.
	if err := os.Remove(ImportJournalPath(cfgPath)); err != nil {
		t.Fatal(err)
	}
	journal, _, _ := round13Journal(t)
	journal.ConfigPath = cfgPath
	if err := WriteImportJournal(journal); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".import-journal.tmp-") &&
			!strings.Contains(entry.Name(), "not_ours") {
			t.Fatalf("journal temp left after write: %s", entry.Name())
		}
	}
}

// Token-key floor: LoadStrict (a NEW/restored config) refuses
// a short token key; the live load only warns, so an existing
// install sealed under a short key still starts.
func TestTokenKeyFloorStrictVsLive(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	path := filepath.Join(dir, "oauth_config.json")
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"short","root_folder_id":"abc","admin_username":"admin","admin_password_hash":"$2a$10$abcdefghijklmnopqrstuuVZp6FqJ0J0J0J0J0J0J0J0J0J0J0J0J"}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStrict(path); err == nil ||
		!strings.Contains(err.Error(), "token_encryption_key") ||
		!strings.Contains(err.Error(), "32") {
		t.Fatalf("LoadStrict short token key: err = %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("live Load with short token key refused (lockout): %v", err)
	}
	found := false
	for _, warning := range cfg.Warnings() {
		if strings.Contains(warning, "token_encryption_key") &&
			strings.Contains(warning, "32") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no strong token-key warning in %v", cfg.Warnings())
	}
}
