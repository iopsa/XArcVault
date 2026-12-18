package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const journalTestPrevConfig = `{"secret_key":"prev-secret-key-0123456789abcdef","token_encryption_key":"prev-token-key-0123456789abcdef0","root_folder_id":"abc","admin_username":"admin","admin_password_hash":"$2a$10$abcdefghijklmnopqrstuuVZp6FqJ0J0J0J0J0J0J0J0J0J0J0J0J"}` + "\n"
const journalTestNewConfig = `{"secret_key":"new-secret-key-0123456789abcdef0","token_encryption_key":"new-token-key-0123456789abcdef00","root_folder_id":"xyz","admin_username":"admin","admin_password_hash":"$2a$10$abcdefghijklmnopqrstuuVZp6FqJ0J0J0J0J0J0J0J0J0J0J0J"}` + "\n"

// A prepared journal (crash mid-import) is rolled back
// automatically at Load: config, tokens and the service-account
// set return to the pre-import bytes, journal + .bak copies go.
func TestImportJournalRecoveryOnLoad(t *testing.T) {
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
	tokensPath := filepath.Join(credDir, "oauth_tokens.json")
	prevSA := []byte(`{"type":"service_account","client_email":"prev@example.com"}`)
	// Mixed post-crash state: imported config/tokens, an imported
	// SA replacing the previous one, plus .bak copies.
	for path, data := range map[string][]byte{
		cfgPath:                                 []byte(journalTestNewConfig),
		cfgPath + ".bak":                        []byte(journalTestPrevConfig),
		tokensPath:                              []byte(`{"new@example.com":{}}`),
		tokensPath + ".bak":                     []byte(`{"prev@example.com":{}}`),
		filepath.Join(credDir, "imported.json"): []byte(`{"type":"service_account","client_email":"new@example.com"}`),
		filepath.Join(credDir, "prev.json.bak"): prevSA,
		filepath.Join(credDir, "notes.json"):    []byte(`{"type":"other"}`),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	journal := &ImportJournal{
		ConfigPath:             cfgPath,
		ConfigExists:           true,
		Config:                 []byte(journalTestPrevConfig),
		TokensPath:             tokensPath,
		TokensExists:           true,
		Tokens:                 []byte(`{"prev@example.com":{}}`),
		CredentialsDir:         credDir,
		ServiceAccountsManaged: true,
		ServiceAccounts:        map[string][]byte{"prev.json": prevSA},
	}
	if err := WriteImportJournal(journal); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(ImportJournalPath(cfgPath)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("journal mode = %v, %v; want 0600", info, err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SecretKey() != "prev-secret-key-0123456789abcdef" {
		t.Fatalf("secret after recovery = %q, want pre-import", cfg.SecretKey())
	}
	if data, _ := os.ReadFile(tokensPath); !strings.Contains(string(data), "prev@example.com") {
		t.Fatalf("tokens after recovery = %s, want pre-import", data)
	}
	if data, err := os.ReadFile(filepath.Join(credDir, "prev.json")); err != nil || string(data) != string(prevSA) {
		t.Fatalf("prev SA after recovery = %s, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(credDir, "imported.json")); !os.IsNotExist(err) {
		t.Fatal("imported SA survived recovery")
	}
	if _, err := os.Stat(filepath.Join(credDir, "notes.json")); err != nil {
		t.Fatal("non-SA file touched by recovery")
	}
	for _, gone := range []string{
		ImportJournalPath(cfgPath), cfgPath + ".bak", tokensPath + ".bak",
		filepath.Join(credDir, "prev.json.bak"),
	} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("%s survived recovery cleanup", gone)
		}
	}
}

// A committed journal never rolls back: the imported state
// stays, only journal + .bak cleanup happens.
func TestImportJournalCommittedKeepsState(t *testing.T) {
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
	tokensPath := filepath.Join(credDir, "oauth_tokens.json")
	if err := os.WriteFile(cfgPath, []byte(journalTestNewConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath+".bak", []byte(journalTestPrevConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	journal := &ImportJournal{
		ConfigPath:     cfgPath,
		ConfigExists:   true,
		Config:         []byte(journalTestPrevConfig),
		TokensPath:     tokensPath,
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
	if cfg.SecretKey() != "new-secret-key-0123456789abcdef0" {
		t.Fatalf("secret = %q, want committed import kept", cfg.SecretKey())
	}
	if _, err := os.Stat(ImportJournalPath(cfgPath)); !os.IsNotExist(err) {
		t.Fatal("committed journal not cleaned")
	}
	if _, err := os.Stat(cfgPath + ".bak"); !os.IsNotExist(err) {
		t.Fatal(".bak not cleaned after committed journal")
	}
}

// Trailing ]/} garbage after the config object is rejected
// (dec.More() used to report false for it).
func TestConfigTrailingGarbageRejected(t *testing.T) {
	for _, suffix := range []string{" ]", " }", " garbage", ` {"x":1}`} {
		path := writeConfig(t, journalTestPrevConfig+suffix)
		t.Setenv("APP_DOMAIN", "")
		t.Setenv("TOKEN_ENCRYPTION_KEY", "")
		if _, err := Load(path); err == nil {
			t.Errorf("config with trailing %q loaded, want error", suffix)
		}
	}
}

// Redirect URI host must match an explicitly set APP_DOMAIN
// (or a subdomain); loopback dev redirects and unset APP_DOMAIN
// are unaffected.
func TestRedirectURIHostVsAppDomain(t *testing.T) {
	mk := func(appDomain, redirect string) *Config {
		t.Helper()
		path := writeConfig(t, `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","redirect_uri":"`+redirect+`"}`)
		t.Setenv("APP_DOMAIN", appDomain)
		t.Setenv("TOKEN_ENCRYPTION_KEY", "")
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	if got := mk("example.org", "https://evil.example.net/cb").RedirectURI(); got != "" {
		t.Errorf("mismatched redirect kept: %q, want cleared", got)
	}
	if got := mk("example.org", "https://example.org/cb").RedirectURI(); got != "https://example.org/cb" {
		t.Errorf("apex redirect = %q, want kept", got)
	}
	if got := mk("example.org", "https://api.example.org/cb").RedirectURI(); got != "https://api.example.org/cb" {
		t.Errorf("subdomain redirect = %q, want kept", got)
	}
	if got := mk("example.org", "https://notexample.org/cb").RedirectURI(); got != "" {
		t.Errorf("look-alike suffix redirect kept: %q, want cleared", got)
	}
	if got := mk("example.org", "http://localhost:3098/cb").RedirectURI(); got != "http://localhost:3098/cb" {
		t.Errorf("loopback redirect = %q, want kept", got)
	}
	if got := mk("", "https://anything.example.net/cb").RedirectURI(); got != "https://anything.example.net/cb" {
		t.Errorf("unset APP_DOMAIN redirect = %q, want kept", got)
	}
}

// A successful persist removes the .bak it wrote (it holds
// secrets); it must not linger.
func TestPersistRemovesBakAfterSuccess(t *testing.T) {
	path := writeConfig(t, journalTestPrevConfig)
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.BumpSessionVersion(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatalf(".bak lingered after successful persist (err=%v)", err)
	}
}
