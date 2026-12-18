package config

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// Round 4 H1: config warnings never quote stored secret/URL
// values — they are served to plain sessions via GET settings.
func TestConfigWarningsRedactSecretsAndURLs(t *testing.T) {
	hash := mustHash(t, "a-real-password-123")
	content := `{"secret_key":1234567890123456789012345678901234567890,"token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"abc","admin_password_hash":"` + hash + `","backend_url":"https://user:passw0rd-value@vault.test","client_secret":98765432109876543210,"totp_secret":555444333222111000}`
	path := writeConfig(t, content)
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cfg.Warnings(), "\n")
	for _, leaked := range []string{"1234567890123456789012345678901234567890", "98765432109876543210", "555444333222111000", "passw0rd-value", "user:"} {
		if strings.Contains(joined, leaked) {
			t.Errorf("warnings leak %q:\n%s", leaked, joined)
		}
	}
	// Round 5 M4: the numeric fields are resealed/migrated on
	// load, so their migration warnings clear once repaired.
	if strings.Contains(joined, "secret_key is a number") ||
		strings.Contains(joined, "client_secret") {
		t.Errorf("repaired numeric-field warnings not cleared:\n%s", joined)
	}
}

// Round 4 H1: warnings are keyed and cleared when the field is
// repaired/resealed, so a fixed field stops warning.
func TestConfigWarningsClearedByKey(t *testing.T) {
	hash := mustHash(t, "a-real-password-123")
	path := writeConfig(t, configWithHash(hash))
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.mu.Lock()
	cfg.warnfKey("client_secret", "config: client_secret could not be decrypted; reconnect required")
	cfg.warnfKey("secret_key", "config: secret_key is too short")
	cfg.mu.Unlock()
	if len(cfg.Warnings()) == 0 {
		t.Fatal("warnings not recorded")
	}
	cfg.mu.Lock()
	cfg.clearWarningsLocked("client_secret")
	cfg.mu.Unlock()
	joined := strings.Join(cfg.Warnings(), "\n")
	if strings.Contains(joined, "client_secret") {
		t.Errorf("cleared warning still present:\n%s", joined)
	}
	if !strings.Contains(joined, "secret_key") {
		t.Errorf("unrelated warning dropped:\n%s", joined)
	}
}

// Round 4 M1/M3: committed-cleanup pending does not block
// persistence; prepared pending revokes in memory only; reload
// preserves both flags and the memory revocation overlay.
func TestJournalCleanupVsPreparedAndReloadPreserves(t *testing.T) {
	hash := mustHash(t, "a-real-password-123")
	path := writeConfig(t, configWithHash(hash))
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MarkJournalCleanupPending()
	if cfg.JournalPending() {
		t.Fatal("cleanup pending reported as prepared pending")
	}
	exp := time.Now().Add(time.Hour).Unix()
	if err := cfg.RevokeJTI("jti-cleanup", exp); err != nil {
		t.Fatalf("revoke during cleanup pending: %v", err)
	}
	if !cfg.IsTokenRevoked("jti-cleanup") {
		t.Fatal("cleanup-pending revocation not recorded")
	}
	cfg.MarkJournalPending()
	before, _ := os.ReadFile(path)
	if err := cfg.RevokeJTI("jti-prepared", exp); err != nil {
		t.Fatalf("revoke during prepared pending: %v", err)
	}
	if !cfg.IsTokenRevoked("jti-prepared") {
		t.Fatal("prepared-pending revocation not in memory overlay")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("prepared-pending revocation persisted to disk (would roll back)")
	}
	unlock := cfg.LockWrites()
	err = cfg.ReloadFromDiskLocked()
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.JournalPending() || !cfg.JournalCleanupPending() {
		t.Fatal("reload cleared journal flags")
	}
	if !cfg.IsTokenRevoked("jti-prepared") {
		t.Fatal("reload resurrected memory-revoked token")
	}
}

// Round 4 low: cancellable write lock.
func TestLockWritesContextCancelled(t *testing.T) {
	hash := mustHash(t, "a-real-password-123")
	path := writeConfig(t, configWithHash(hash))
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	unlock := cfg.LockWrites()
	defer unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cfg.LockWritesContext(ctx); err == nil {
		t.Fatal("LockWritesContext with cancelled ctx acquired held lock")
	}
}

// Round 4 low: all reserved example hosts, trailing dot/port.
func TestIsReservedExampleHostRound4(t *testing.T) {
	for _, host := range []string{
		"example.com", "example.org", "example.net", "foo.example",
		"panel.example.com", "EXAMPLE.ORG.", "example.net:8443",
		"example.com.:443",
	} {
		if !IsReservedExampleHost(host) {
			t.Errorf("IsReservedExampleHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"vault.test", "notexample.com", "example.com.evil.test", ""} {
		if IsReservedExampleHost(host) {
			t.Errorf("IsReservedExampleHost(%q) = true, want false", host)
		}
	}
}
