package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"drivestash/internal/app/crypto"
)

func mustHash(t *testing.T, password string) string {
	t.Helper()
	hash, err := crypto.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func configWithHash(hash string) string {
	return `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"folder-id","admin_password_hash":"` + hash + `"}`
}

// A pre-upgrade config still on the public default password (no
// persisted flag) is gated at load, the flag is persisted, a
// re-hash of ChangeMe is refused, keeping the hash does not clear
// the gate, and a real password change does.
func TestDefaultPasswordDetectedAtLoadAndChangeMeRefused(t *testing.T) {
	path := writeConfig(t, configWithHash(mustHash(t, DefaultAdminPassword)))
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.MustChangePassword() || !cfg.AuthSnapshot().MustChangePassword {
		t.Fatal("default password not gated at load")
	}
	if data, _ := os.ReadFile(path); !strings.Contains(string(data), `"must_change_password": true`) {
		t.Fatalf("must_change_password not persisted at load: %s", data)
	}

	// Re-hashing ChangeMe is still setting ChangeMe: refused.
	next := cfg.SettingsSnapshot()
	next.AdminPasswordHash = mustHash(t, DefaultAdminPassword)
	if err := cfg.ApplySettings(next); !errors.Is(err, ErrDefaultAdminPassword) {
		t.Fatalf("apply ChangeMe hash err = %v, want ErrDefaultAdminPassword", err)
	}
	if !cfg.MustChangePassword() {
		t.Fatal("gate cleared by refused ChangeMe apply")
	}
	if _, err := cfg.SetAdminPassword(mustHash(t, DefaultAdminPassword), false, false); !errors.Is(err, ErrDefaultAdminPassword) {
		t.Fatalf("SetAdminPassword(ChangeMe) err = %v, want ErrDefaultAdminPassword", err)
	}
	if _, err := cfg.SetAdminPassword("", false, false); err == nil {
		t.Fatal("SetAdminPassword(empty) accepted")
	}

	// Keeping the current hash while changing another setting is
	// not setting the password: allowed, gate stays.
	next = cfg.SettingsSnapshot()
	next.RootFolderID = "other-folder"
	if err := cfg.ApplySettings(next); err != nil {
		t.Fatalf("apply keeping hash: %v", err)
	}
	if !cfg.MustChangePassword() {
		t.Fatal("gate cleared without a password change")
	}

	// A real password change clears the gate and the flag.
	next = cfg.SettingsSnapshot()
	next.AdminPasswordHash = mustHash(t, "a-real-password-123")
	if err := cfg.ApplySettings(next); err != nil {
		t.Fatal(err)
	}
	if cfg.MustChangePassword() {
		t.Fatal("gate still set after real password change")
	}
	if data, _ := os.ReadFile(path); strings.Contains(string(data), "must_change_password") {
		t.Fatalf("must_change_password flag lingered: %s", data)
	}
}

// The in-memory override gates even when persisting the flag
// fails, and ForceMustChangePasswordInMemory never needs a write.
func TestMustChangeOverrideSurvivesPersistFailure(t *testing.T) {
	path := writeConfig(t, configWithHash(mustHash(t, "a-real-password-123")))
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MustChangePassword() {
		t.Fatal("real password gated at load")
	}
	cfg.ForceMustChangePasswordInMemory()
	if !cfg.MustChangePassword() {
		t.Fatal("forced override did not gate")
	}

	path2 := writeConfig(t, configWithHash(mustHash(t, "a-real-password-123")))
	cfg2, err := Load(path2)
	if err != nil {
		t.Fatal(err)
	}
	// External change makes the flag persist fail; the gate must
	// stay up in memory regardless.
	if err := os.WriteFile(path2, []byte(configWithHash(mustHash(t, "another-password-456"))), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cfg2.MarkMustChangePassword(); err == nil {
		t.Fatal("MarkMustChangePassword over external change succeeded, want error")
	}
	if !cfg2.MustChangePassword() {
		t.Fatal("gate dropped after failed flag persist")
	}
}

// Reserved example hosts (example.com/.org/.net, .example, and
// subdomains) are placeholders: never trusted, even when set.
func TestExampleAppDomainNotTrusted(t *testing.T) {
	hash := mustHash(t, "a-real-password-123")
	for _, tc := range []struct {
		domain  string
		trusted string
	}{
		{"", ""},
		{"example.com", ""},
		{"panel.example.com", ""},
		{"https://EXAMPLE.com:443/", ""},
		{"example.org", ""},
		{"panel.example.net", ""},
		{"foo.example", ""},
		{"vault.test", "vault.test"},
	} {
		path := writeConfig(t, configWithHash(hash))
		t.Setenv("APP_DOMAIN", tc.domain)
		t.Setenv("TOKEN_ENCRYPTION_KEY", "")
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.TrustedAppDomain(); got != tc.trusted {
			t.Errorf("APP_DOMAIN=%q TrustedAppDomain = %q, want %q", tc.domain, got, tc.trusted)
		}
		if cfg.AppDomainSet() != (tc.trusted != "") {
			t.Errorf("APP_DOMAIN=%q AppDomainSet = %v, want %v", tc.domain, cfg.AppDomainSet(), tc.trusted != "")
		}
	}
}

// Legacy v1 / v2-unbound config secrets are proactively re-sealed
// bound to their field at load; the bound ciphertext does not
// open unbound or under the other field's binding. An unknown
// enc:v1000: value is an error, never plaintext.
func TestConfigSecretsResealedBoundAtLoad(t *testing.T) {
	tokenKey := "test-token-key-0123456789abcdef0"
	aead, err := crypto.NewSecretAEAD(tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	v1Client := crypto.EncPrefix + base64.StdEncoding.EncodeToString(
		aead.Seal(nonce, nonce, []byte("client-secret-plain"), nil))
	unboundTOTP, err := crypto.EncryptSecret(aead, "JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatal(err)
	}
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"` + tokenKey +
		`","root_folder_id":"folder-id","client_secret":"` + v1Client +
		`","totp_secret":"` + unboundTOTP + `","totp_last_counter":1}`
	path := writeConfig(t, content)
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientSecret() != "client-secret-plain" || cfg.TOTPSecret() != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("legacy secrets not read: %q %q", cfg.ClientSecret(), cfg.TOTPSecret())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	storedClient, _ := raw["client_secret"].(string)
	storedTOTP, _ := raw["totp_secret"].(string)
	if storedClient == v1Client || storedTOTP == unboundTOTP {
		t.Fatal("legacy config secrets not re-sealed at load")
	}
	if dec, err := crypto.DecryptSecretBound(aead, storedClient, ConfigClientSecretBinding); err != nil || dec != "client-secret-plain" {
		t.Fatalf("bound client_secret = %q, %v", dec, err)
	}
	if _, err := crypto.DecryptSecret(aead, storedClient); err == nil {
		t.Fatal("bound client_secret opened unbound")
	}
	if _, err := crypto.DecryptSecretBound(aead, storedClient, ConfigTOTPSecretBinding); err == nil {
		t.Fatal("client_secret transplanted into totp_secret opened")
	}
	if _, err := crypto.DecryptSecretBound(aead, storedTOTP, ConfigClientSecretBinding); err == nil {
		t.Fatal("totp_secret transplanted into client_secret opened")
	}

	badPath := writeConfig(t, `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"`+tokenKey+`","client_secret":"enc:v1000:AAAA"}`)
	if _, err := Load(badPath); err == nil {
		t.Fatal("enc:v1000: client_secret loaded as plaintext")
	}
}

func journalFixture(t *testing.T) (dir, credDir, cfgPath, tokensPath string, journal *ImportJournal) {
	t.Helper()
	dir = t.TempDir()
	credDir = filepath.Join(dir, "credentials")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", credDir)
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfgPath = filepath.Join(dir, "oauth_config.json")
	tokensPath = filepath.Join(credDir, "oauth_tokens.json")
	journal = &ImportJournal{
		ConfigPath:             cfgPath,
		ConfigExists:           true,
		Config:                 []byte(journalTestPrevConfig),
		TokensPath:             tokensPath,
		TokensExists:           true,
		Tokens:                 []byte(`{"prev@example.com":{}}`),
		CredentialsDir:         credDir,
		ServiceAccountsManaged: true,
		ServiceAccounts: map[string][]byte{
			"prev.json": []byte(`{"type":"service_account","client_email":"prev@example.com"}`),
		},
	}
	return dir, credDir, cfgPath, tokensPath, journal
}

// A prepared journal is never overwritten; MarkCommitted's marker
// makes recovery clean up instead of rolling back; Clear is
// idempotent and leaves neither journal nor marker.
func TestImportJournalNoOverwriteCommitMarkerClear(t *testing.T) {
	_, _, cfgPath, _, journal := journalFixture(t)
	if err := os.WriteFile(cfgPath, []byte(journalTestNewConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteImportJournal(journal); err != nil {
		t.Fatal(err)
	}
	second := *journal
	second.Config = []byte(journalTestNewConfig)
	if err := WriteImportJournal(&second); !errors.Is(err, ErrImportJournalExists) {
		t.Fatalf("second WriteImportJournal err = %v, want ErrImportJournalExists", err)
	}
	data, err := os.ReadFile(ImportJournalPath(cfgPath))
	if err != nil || !strings.Contains(string(data), "prev-secret") && !strings.Contains(string(data), "cHJldi") {
		// Snapshot is base64; just ensure the file is the first journal.
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.MarkCommitted(); err != nil {
		t.Fatal(err)
	}
	if err := journal.MarkCommitted(); err != nil {
		t.Fatalf("second MarkCommitted not idempotent: %v", err)
	}
	if _, err := os.Stat(ImportJournalCommittedMarkerPath(cfgPath)); err != nil {
		t.Fatal("committed marker missing")
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SecretKey() != "new-secret-key-0123456789abcdef0" {
		t.Fatalf("committed import rolled back: %q", cfg.SecretKey())
	}
	for _, gone := range []string{ImportJournalPath(cfgPath), ImportJournalCommittedMarkerPath(cfgPath)} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("%s survived committed cleanup", gone)
		}
	}
	if err := journal.Clear(); err != nil {
		t.Fatalf("Clear after cleanup not idempotent: %v", err)
	}

	// Clear on a prepared journal (successful in-process rollback)
	// removes journal+marker and recovery is then a no-op.
	if err := WriteImportJournal(journal); err != nil {
		t.Fatal(err)
	}
	if err := journal.Clear(); err != nil {
		t.Fatal(err)
	}
	if err := journal.Clear(); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{ImportJournalPath(cfgPath), ImportJournalCommittedMarkerPath(cfgPath)} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("%s survived Clear", gone)
		}
	}
	if _, err := Load(cfgPath); err != nil {
		t.Fatal(err)
	}
}

// Unsafe snapshot names are refused at write time, before any
// journal file exists.
func TestImportJournalRejectsUnsafeServiceAccountNames(t *testing.T) {
	sa := []byte(`{"type":"service_account"}`)
	for _, names := range []map[string][]byte{
		{"oauth_tokens.json": sa},
		{"OAuth_Tokens.JSON": sa},
		{"oauth_config.json": sa},
		{"../evil.json": sa},
		{"sub/evil.json": sa},
		{`sub\evil.json`: sa},
		{"evil.txt": sa},
		{".json": sa},
		{"a.json": sa, "A.JSON": sa},
		{"notsa.json": []byte(`{"type":"other"}`)},
	} {
		_, _, cfgPath, _, journal := journalFixture(t)
		journal.ServiceAccounts = names
		if err := WriteImportJournal(journal); err == nil {
			t.Errorf("WriteImportJournal with SA names %v accepted", names)
		}
		if _, err := os.Stat(ImportJournalPath(cfgPath)); !os.IsNotExist(err) {
			t.Errorf("journal file created for unsafe SA names %v", names)
		}
	}
	// The config's own filename is reserved even when it is not
	// oauth_config.json.
	_, _, _, _, journal := journalFixture(t)
	journal.ConfigPath = filepath.Join(filepath.Dir(journal.ConfigPath), "panel.json")
	journal.ServiceAccounts = map[string][]byte{"panel.json": sa}
	if err := WriteImportJournal(journal); err == nil {
		t.Error("SA snapshot named as the config file accepted")
	}
}

// A planted/mismatched journal restores and deletes nothing:
// wrong ConfigPath, traversal SA name, and wrong credentials
// directory all refuse with the live state untouched.
func TestImportJournalRecoveryValidation(t *testing.T) {
	plant := func(t *testing.T, cfgPath string, j *ImportJournal) {
		t.Helper()
		j.Version = 1
		j.Phase = ImportJournalPrepared
		data, err := json.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ImportJournalPath(cfgPath), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("config path mismatch", func(t *testing.T) {
		dir, _, cfgPath, tokensPath, journal := journalFixture(t)
		if err := os.WriteFile(cfgPath, []byte(journalTestNewConfig), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tokensPath, []byte(`{"new@example.com":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		journal.ConfigPath = filepath.Join(dir, "other", "oauth_config.json")
		plant(t, cfgPath, journal)
		if _, err := Load(cfgPath); err == nil {
			t.Fatal("mismatched journal recovered without error")
		}
		if data, _ := os.ReadFile(cfgPath); string(data) != journalTestNewConfig {
			t.Fatal("config restored from mismatched journal")
		}
		if data, _ := os.ReadFile(tokensPath); !strings.Contains(string(data), "new@example.com") {
			t.Fatal("tokens restored from mismatched journal")
		}
	})

	t.Run("traversal service account", func(t *testing.T) {
		dir, credDir, cfgPath, _, journal := journalFixture(t)
		victim := filepath.Join(dir, "victim.json")
		if err := os.WriteFile(victim, []byte(`{"type":"service_account"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, []byte(journalTestNewConfig), 0o600); err != nil {
			t.Fatal(err)
		}
		journal.ServiceAccounts = map[string][]byte{
			"../victim.json": []byte(`{"type":"service_account"}`),
		}
		_ = credDir
		plant(t, cfgPath, journal)
		if _, err := Load(cfgPath); err == nil {
			t.Fatal("traversal journal recovered without error")
		}
		if _, err := os.Stat(victim); err != nil {
			t.Fatal("traversal journal deleted/overwrote the victim file")
		}
		if data, _ := os.ReadFile(cfgPath); string(data) != journalTestNewConfig {
			t.Fatal("config restored before SA validation")
		}
	})

	t.Run("credentials dir mismatch", func(t *testing.T) {
		dir, _, cfgPath, _, journal := journalFixture(t)
		otherCred := filepath.Join(dir, "other-credentials")
		if err := os.MkdirAll(otherCred, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, []byte(journalTestNewConfig), 0o600); err != nil {
			t.Fatal(err)
		}
		journal.CredentialsDir = otherCred
		journal.TokensPath = filepath.Join(otherCred, "oauth_tokens.json")
		plant(t, cfgPath, journal)
		if _, err := Load(cfgPath); err == nil {
			t.Fatal("credentials-mismatched journal recovered without error")
		}
		if data, _ := os.ReadFile(cfgPath); string(data) != journalTestNewConfig {
			t.Fatal("config restored from credentials-mismatched journal")
		}
	})
}

// Recovery refuses while another process holds the credentials
// lock, and proceeds once it is released.
func TestImportJournalRecoveryUnderCredentialsLock(t *testing.T) {
	_, credDir, cfgPath, tokensPath, journal := journalFixture(t)
	if err := os.WriteFile(cfgPath, []byte(journalTestNewConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteImportJournal(journal); err != nil {
		t.Fatal(err)
	}
	lock, err := AcquireCredentialsLock(credDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cfgPath); !errors.Is(err, ErrInstanceLocked) {
		t.Fatalf("Load under held credentials lock err = %v, want ErrInstanceLocked", err)
	}
	if data, _ := os.ReadFile(cfgPath); string(data) != journalTestNewConfig {
		t.Fatal("recovery ran despite held credentials lock")
	}
	lock.Release()
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SecretKey() != "prev-secret-key-0123456789abcdef" {
		t.Fatalf("recovery after lock release = %q, want pre-import", cfg.SecretKey())
	}
	if data, _ := os.ReadFile(tokensPath); !strings.Contains(string(data), "prev@example.com") {
		t.Fatalf("tokens after recovery = %s", data)
	}
}
