package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
)

func writeTokenStore(t *testing.T, cfgPath, content string) string {
	t.Helper()
	dir := filepath.Dir(cfgPath)
	credDir := filepath.Join(dir, "credentials")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(credDir, "oauth_tokens.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func sealedWith(t *testing.T, key, plain string) string {
	t.Helper()
	aead, err := crypto.NewSecretAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := crypto.EncryptSecret(aead, plain)
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

// Legacy config without token_encryption_key whose tokens were sealed
// under secret_key: the secret is decrypt-checked and persisted as
// the token key instead of minting a fresh key over live tokens.
func TestLegacyTokenKeyMigrationFromSecret(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"legacy-secret-key-0123456789abcdef","admin_username":"admin"}`)
	enc := sealedWith(t, "legacy-secret-key-0123456789abcdef", "refresh-value")
	writeTokenStore(t, path, `{"a@example.com":{"refresh_token":"`+enc+`","scopes":["https://www.googleapis.com/auth/drive"]}}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TokenKey() != "legacy-secret-key-0123456789abcdef" {
		t.Fatalf("token key = %q, want migrated secret_key", cfg.TokenKey())
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), `"token_encryption_key": "legacy-secret-key-0123456789abcdef"`) {
		t.Fatalf("migrated token key not persisted: %s", raw)
	}
	if len(cfg.Warnings()) == 0 {
		t.Fatal("migration produced no warning")
	}
}

// Legacy config without a token key whose tokens do NOT decrypt with
// secret_key (e.g. TOKEN_ENCRYPTION_KEY was removed): fail loudly,
// name the env var, and mint nothing.
func TestLegacyTokenKeyMissingUndecryptableFails(t *testing.T) {
	content := `{"secret_key":"legacy-secret-key-0123456789abcdef","admin_username":"admin"}`
	path := writeConfig(t, content)
	enc := sealedWith(t, "some-other-key-0123456789abcdef00", "refresh-value")
	writeTokenStore(t, path, `{"a@example.com":{"refresh_token":"`+enc+`"}}`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("Load succeeded over undecryptable tokens with no token key")
	}
	if !strings.Contains(err.Error(), "TOKEN_ENCRYPTION_KEY") ||
		!strings.Contains(err.Error(), "token_encryption_key") {
		t.Fatalf("error does not name the missing key/env var: %v", err)
	}
	raw, _ := os.ReadFile(path)
	if string(raw) != content {
		t.Fatalf("config modified despite failure (minted key?): %s", raw)
	}
}

// Env-only token key: works while set, and removing it produces the
// loud error naming TOKEN_ENCRYPTION_KEY.
func TestEnvTokenKeyRemovalErrorNamesVar(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"file-secret-key-0123456789abcdef0","admin_username":"admin"}`)
	enc := sealedWith(t, "env-token-key-0123456789abcdef000", "refresh-value")
	writeTokenStore(t, path, `{"a@example.com":{"refresh_token":"`+enc+`"}}`)
	t.Setenv("TOKEN_ENCRYPTION_KEY", "env-token-key-0123456789abcdef000")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.TokenKeyFromEnv() {
		t.Fatal("env token key not in effect")
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "env-token-key") {
		t.Fatalf("env token key persisted to file: %s", raw)
	}
	if err := os.Unsetenv("TOKEN_ENCRYPTION_KEY"); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil ||
		!strings.Contains(err.Error(), "TOKEN_ENCRYPTION_KEY") {
		t.Fatalf("load after env removal: err=%v, want loud TOKEN_ENCRYPTION_KEY error", err)
	}
}

func TestTolerantLegacyConfigMigration(t *testing.T) {
	path := writeConfig(t, `{
		"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t",
		"admin_username":"",
		"client_id":42,
		"admin_domain_only":"yes",
		"account_storage_cap_bytes":1073741824.6,
		"primary_download_account":"not-an-email",
		"backend_url":"not a url"
	}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminUsername() != "admin" {
		t.Fatalf("username = %q, want reset to admin", cfg.AdminUsername())
	}
	if cfg.ClientID() != "42" {
		t.Fatalf("client_id = %q, want migrated \"42\"", cfg.ClientID())
	}
	if !cfg.AdminDomainOnly() {
		t.Fatal("admin_domain_only \"yes\" not migrated to true")
	}
	if cfg.AccountStorageCapBytes() != 1073741825 {
		t.Fatalf("cap = %d, want rounded 1073741825", cfg.AccountStorageCapBytes())
	}
	if cfg.PrimaryDownloadAccount() != "" || cfg.BackendURL() != "" {
		t.Fatal("invalid primary/backend not cleared")
	}
	if len(cfg.Warnings()) < 4 {
		t.Fatalf("expected migration warnings, got %v", cfg.Warnings())
	}
	// Numeric boolean variant.
	path = writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t","admin_domain_only":1}`)
	cfg, err = Load(path)
	if err != nil || !cfg.AdminDomainOnly() {
		t.Fatalf("numeric admin_domain_only: cfg=%v err=%v", cfg, err)
	}
}

func TestInvalidEnvFailsLoudly(t *testing.T) {
	for name, value := range map[string]string{
		"PORT":                      "not-a-port",
		"ADMIN_DOMAIN_ONLY":         "maybe",
		"ACCOUNT_STORAGE_CAP_BYTES": "lots",
		"MAX_UPLOAD_BYTES":          "-1",
		"BACKEND_URL":               "ftp://example.com",
		"AUTH_URL":                  "example.com",
		"APP_DOMAIN":                "not a domain!",
		"BIND_ADDR":                 "not a host!",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t"}`)
			if _, err := Load(path); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("Load with %s=%q: err=%v, want loud error naming the variable", name, value, err)
			}
		})
	}
}

func TestSessionVersionBoundAndRotation(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"bound-secret-key-0123456789abcde","token_encryption_key":"t","session_version":2147483647}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	secretBefore := cfg.SecretKey()
	sv, err := cfg.BumpSessionVersion()
	if err != nil {
		t.Fatal(err)
	}
	if sv != 1 || cfg.SecretKey() == secretBefore {
		t.Fatalf("bump at bound: sv=%d secretRotated=%v, want sv=1 with rotated secret", sv, cfg.SecretKey() != secretBefore)
	}
	// The rotated state reloads cleanly (no brick).
	if _, err := Load(path); err != nil {
		t.Fatalf("reload after rotation: %v", err)
	}
	unlock := cfg.LockWrites()
	err = cfg.SetSessionVersionLocked(MaxSessionVersion + 1)
	unlock()
	if err == nil {
		t.Fatal("SetSessionVersionLocked above bound succeeded")
	}
}

func TestLogoutDenylistPersists(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour).Unix()
	if err := cfg.RevokeJTI("jti-1", exp); err != nil {
		t.Fatal(err)
	}
	if !cfg.IsTokenRevoked("jti-1") || cfg.IsTokenRevoked("jti-2") || cfg.IsTokenRevoked("") {
		t.Fatal("denylist lookup wrong")
	}
	cfg2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg2.IsTokenRevoked("jti-1") {
		t.Fatal("denylist not persisted across reload")
	}
	// Expired entries are not stored.
	if err := cfg.RevokeJTI("jti-old", time.Now().Add(-time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if cfg.IsTokenRevoked("jti-old") {
		t.Fatal("expired jti reported revoked")
	}
}

func TestBakFailureDoesNotBlockTOTPPersist(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// A directory where the .bak file belongs makes the .bak write fail.
	if err := os.Mkdir(path+".bak", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cfg.SetTOTPSecretWithCounter("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 100); err != nil {
		t.Fatalf("TOTP persist blocked by .bak failure: %v", err)
	}
	if !cfg.ConsumeTOTPCounter(101, TOTPSecretHash("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")) {
		t.Fatal("TOTP counter consume blocked by .bak failure")
	}
	// Settings writes still require the .bak copy.
	s := cfg.SettingsSnapshot()
	s.RootFolderID = "root2"
	if err := cfg.ApplySettings(s); err == nil {
		t.Fatal("settings persist succeeded despite unwritable .bak")
	}
}

func TestRecoveryLoadAndSetPasswordClearTOTP(t *testing.T) {
	encTOTP := sealedWith(t, "lost-key-0123456789abcdef0123456", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	encClient := sealedWith(t, "lost-key-0123456789abcdef0123456", "client-secret-value")
	content := `{"secret_key":"rec-secret-key-0123456789abcdef0","token_encryption_key":"rec-token-key-0123456789abcdef00","admin_username":"admin","session_version":7,` +
		`"totp_secret":"` + encTOTP + `","totp_last_counter":100,"client_secret":"` + encClient + `","account_storage_cap_bytes":123.5}`
	path := writeConfig(t, content)
	// Normal load fails (key mismatch); recovery load must not.
	if _, err := Load(path); err == nil {
		t.Fatal("normal Load succeeded with undecryptable secrets")
	}
	cfg, err := LoadRecovery(path)
	if err != nil {
		t.Fatalf("LoadRecovery: %v", err)
	}
	if len(cfg.Warnings()) == 0 {
		t.Fatal("recovery produced no warnings")
	}
	hash, err := crypto.HashPassword("recovered-password")
	if err != nil {
		t.Fatal(err)
	}
	sv, err := cfg.SetAdminPassword(hash, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if sv != 8 {
		t.Fatalf("sv = %d, want bumped 8", sv)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "totp_secret") {
		t.Fatalf("TOTP not cleared: %s", raw)
	}
	if !strings.Contains(string(raw), encClient) {
		t.Fatalf("undecryptable client_secret ciphertext not preserved: %s", raw)
	}
	// The preserved undecryptable client_secret still blocks a normal
	// load loudly until the key is restored or it is explicitly
	// cleared through recovery.
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "client_secret") {
		t.Fatalf("load with preserved undecryptable client_secret: err=%v", err)
	}
	cfg, err = LoadRecovery(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.SetAdminPassword(hash, false, true); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(path)
	if strings.Contains(string(raw), encClient) {
		t.Fatalf("client_secret not cleared: %s", raw)
	}
	// And the recovered config now loads normally.
	cfg2, err := Load(path)
	if err != nil {
		t.Fatalf("load after recovery: %v", err)
	}
	if !crypto.CompareHashPassword(cfg2.AdminPasswordHash(), "recovered-password") {
		t.Fatal("recovered password does not verify")
	}
	if cfg2.TOTPSecret() != "" {
		t.Fatal("TOTP still enabled after recovery clear")
	}
}

func TestReloadFromDiskLockedSwapAndFailure(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k1-secret-0123456789abcdef012345","token_encryption_key":"t","root_folder_id":"root-a","admin_username":"admin"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"secret_key":"k2-secret-0123456789abcdef012345","token_encryption_key":"t2","root_folder_id":"root-b","admin_username":"boss","session_version":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	if cfg.RootFolderID() != "root-b" || cfg.AdminUsername() != "boss" || cfg.SessionVersion() != 3 {
		t.Fatalf("reload did not swap: root=%q user=%q sv=%d", cfg.RootFolderID(), cfg.AdminUsername(), cfg.SessionVersion())
	}
	// Corrupt replacement: live config untouched.
	if err := os.WriteFile(path, []byte(`{corrupt`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ReloadFromDisk(); err == nil {
		t.Fatal("corrupt reload succeeded")
	}
	if cfg.RootFolderID() != "root-b" {
		t.Fatalf("failed reload mutated live config: root=%q", cfg.RootFolderID())
	}
	// Token lock identity survives reload: a waiter on LockTokens
	// stays blocked across a reload until the holder releases.
	if err := os.WriteFile(path, []byte(`{"secret_key":"k2-secret-0123456789abcdef012345","token_encryption_key":"t2","root_folder_id":"root-b"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	unlock := cfg.LockTokens()
	acquired := make(chan struct{})
	go func() {
		u := cfg.LockTokens()
		close(acquired)
		u()
	}()
	if err := cfg.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-acquired:
		t.Fatal("token lock waiter acquired while holder still held it (lock identity swapped?)")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	select {
	case <-acquired:
	case <-time.After(2 * time.Second):
		t.Fatal("token lock waiter never acquired after release")
	}
}

func TestSettingsVersionChanges(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t","root_folder_id":"root-a"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	v1 := cfg.SettingsVersion()
	if v1 == "" || v1 != cfg.SettingsVersion() {
		t.Fatal("settings version unstable")
	}
	s := cfg.SettingsSnapshot()
	s.RootFolderID = "root-b"
	if err := cfg.ApplySettings(s); err != nil {
		t.Fatal(err)
	}
	if cfg.SettingsVersion() == v1 {
		t.Fatal("version unchanged after settings change")
	}
	v2 := cfg.SettingsVersion()
	if _, err := cfg.EnableTOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 100); err != nil {
		t.Fatal(err)
	}
	if cfg.SettingsVersion() == v2 {
		t.Fatal("version unchanged after TOTP enable")
	}
}
