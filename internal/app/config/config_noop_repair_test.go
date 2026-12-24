package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
)

// H1: ciphertext reuse must never preserve a legacy stored form.
// DecryptSecretAAD returns plaintext as-is and opens v1 under any
// binding, so reuse is gated on !SecretNeedsReseal: plaintext,
// v1, v2-unbound, transplanted and non-string stored values are
// re-sealed bound; only an already-bound value opening to the
// in-memory plaintext is kept verbatim.
func TestEncryptedSecretReuseResealsLegacyForms(t *testing.T) {
	tokenKey := "test-token-key-0123456789abcdef0"
	aead, err := crypto.NewSecretAEAD(tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	plain := "client-secret-plain"
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	v1 := crypto.EncPrefix + base64.StdEncoding.EncodeToString(
		aead.Seal(nonce, nonce, []byte(plain), nil))
	unbound, err := crypto.EncryptSecret(aead, plain)
	if err != nil {
		t.Fatal(err)
	}
	transplanted, err := crypto.EncryptSecretBound(aead, plain, ConfigTOTPSecretBinding)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := crypto.EncryptSecretBound(aead, plain, ConfigClientSecretBinding)
	if err != nil {
		t.Fatal(err)
	}
	boundOther, err := crypto.EncryptSecretBound(aead, "a-different-secret", ConfigClientSecretBinding)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &Config{tokenKey: tokenKey}
	for _, tc := range []struct {
		name   string
		stored interface{}
		reuse  bool
	}{
		{"plaintext", plain, false},
		{"v1", v1, false},
		{"v2-unbound", unbound, false},
		{"transplanted", transplanted, false},
		{"non-string", json.Number("987654321"), false},
		{"missing", nil, false},
		{"bound-other-value", boundOther, false},
		{"bound", bound, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := cfg.encryptedSecretReuseLocked(aead, plain, ConfigClientSecretBinding, tc.stored)
			if err != nil {
				t.Fatal(err)
			}
			if tc.reuse && got != bound {
				t.Fatalf("bound ciphertext not reused verbatim: %q != %q", got, bound)
			}
			if !tc.reuse {
				if s, ok := tc.stored.(string); ok && got == s {
					t.Fatalf("legacy stored form %q preserved verbatim", s)
				}
				if crypto.SecretNeedsReseal(aead, got, ConfigClientSecretBinding) {
					t.Fatalf("result %q still needs reseal", got)
				}
			}
			dec, err := crypto.DecryptSecretBound(aead, got, ConfigClientSecretBinding)
			if err != nil || dec != plain {
				t.Fatalf("result opens to %q, %v; want %q", dec, err, plain)
			}
		})
	}
}

// loadNoopRepairConfig loads a clean config (bound secrets, real
// password) for the no-op repair tests.
func loadNoopRepairConfig(t *testing.T, hash string) (*Config, string) {
	t.Helper()
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"folder-id","admin_password_hash":"` + hash + `","client_id":"abc.apps.googleusercontent.com","client_secret":"GOCSPX-plaintext","redirect_uri":"https://vault.test/cb"}`
	path := writeConfig(t, content)
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, path
}

// M2: a no-op settings save makes an in-memory must-change
// override durable instead of skipping the persist.
func TestNoOpSettingsSaveRepairsMustChangeOverride(t *testing.T) {
	cfg, path := loadNoopRepairConfig(t, mustHash(t, "a-real-password-123"))
	cfg.ForceMustChangePasswordInMemory()
	if data, _ := os.ReadFile(path); strings.Contains(string(data), "must_change_password") {
		t.Fatalf("flag already persisted before no-op save: %s", data)
	}
	if err := cfg.ApplySettings(cfg.SettingsSnapshot()); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); !strings.Contains(string(data), `"must_change_password": true`) {
		t.Fatalf("no-op save did not persist must-change flag: %s", data)
	}
	cfg.mu.RLock()
	defer cfg.mu.RUnlock()
	if !cfg.mustChangePassword {
		t.Fatal("mustChangePassword still not the persisted flag after repair")
	}
}

// M2: a no-op OAuth-credentials save runs the same repair.
func TestNoOpOAuthSaveRepairsMustChangeOverride(t *testing.T) {
	cfg, path := loadNoopRepairConfig(t, mustHash(t, "a-real-password-123"))
	cfg.ForceMustChangePasswordInMemory()
	snap := cfg.SettingsSnapshot()
	// Empty secret keeps the stored one: a true no-op.
	if err := cfg.ApplyOAuthCredentials(snap.ClientID, "", snap.RedirectURI); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); !strings.Contains(string(data), `"must_change_password": true`) {
		t.Fatalf("no-op OAuth save did not persist must-change flag: %s", data)
	}
}

// M2: expired denylist entries that only exist in the file
// (pruned in memory at load, never rewritten since) are pruned
// by a no-op save; live entries stay.
func TestNoOpSettingsSavePrunesExpiredDenylist(t *testing.T) {
	hash := mustHash(t, "a-real-password-123")
	now := time.Now().Unix()
	content := fmt.Sprintf(`{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"folder-id","admin_password_hash":%q,"revoked_jtis":{"expired-jti":%d,"live-jti":%d}}`,
		hash, now-3600, now+3600)
	path := writeConfig(t, content)
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); !strings.Contains(string(data), "expired-jti") {
		t.Fatalf("expired entry already gone before no-op save: %s", data)
	}
	if err := cfg.ApplySettings(cfg.SettingsSnapshot()); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "expired-jti") {
		t.Fatalf("no-op save left expired denylist entry in file: %s", data)
	}
	if !strings.Contains(string(data), "live-jti") {
		t.Fatalf("no-op save dropped live denylist entry: %s", data)
	}

	// An entry that expires in memory after load is pruned too.
	cfg.mu.Lock()
	cfg.revokedJTIs["live-jti"] = now - 1
	cfg.mu.Unlock()
	if err := cfg.ApplySettings(cfg.SettingsSnapshot()); err != nil {
		t.Fatal(err)
	}
	cfg.mu.RLock()
	_, stillThere := cfg.revokedJTIs["live-jti"]
	cfg.mu.RUnlock()
	if stillThere {
		t.Fatal("expired in-memory denylist entry not pruned by no-op save")
	}
	if data, _ := os.ReadFile(path); strings.Contains(string(data), "live-jti") {
		t.Fatalf("expired entry left in file after prune: %s", data)
	}
}

// M2: a no-op save tightens loose config permissions to 0600
// without rewriting the content.
func TestNoOpSettingsSaveTightensPerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not modelled on Windows")
	}
	cfg, path := loadNoopRepairConfig(t, mustHash(t, "a-real-password-123"))
	// One real save first, so the file is in persist-normalized
	// form (canonical match) and the perms repair below is the
	// only thing owed.
	changed := cfg.SettingsSnapshot()
	changed.RootFolderID = "other-folder"
	if err := cfg.ApplySettings(changed); err != nil {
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
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplySettings(cfg.SettingsSnapshot()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config perms after no-op save = %04o, want 0600", perm)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) || !infoBefore.ModTime().Equal(info.ModTime()) {
		t.Fatal("perms repair rewrote the config instead of chmod-only")
	}
}

// M2+H1: when the load-time reseal could not be persisted, the
// file still holds the legacy secret form and the fingerprint
// matches that file; a no-op save is the retry and must reseal
// bound instead of skipping.
func TestNoOpSettingsSaveResealsLegacySecretRetry(t *testing.T) {
	hash := mustHash(t, "a-real-password-123")
	tokenKey := "test-token-key-0123456789abcdef0"
	aead, err := crypto.NewSecretAEAD(tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	plain := "GOCSPX-plaintext"
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	v1 := crypto.EncPrefix + base64.StdEncoding.EncodeToString(
		aead.Seal(nonce, nonce, []byte(plain), nil))
	unbound, err := crypto.EncryptSecret(aead, plain)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		stored string
	}{
		{"plaintext", plain},
		{"v1", v1},
		{"v2-unbound", unbound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, path := loadNoopRepairConfig(t, hash)
			// Simulate the failed load-time reseal: file back
			// to the legacy form, fingerprint matching it,
			// in-memory plaintext unchanged.
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := decodeRawObject(data)
			if err != nil {
				t.Fatal(err)
			}
			raw["client_secret"] = tc.stored
			out, err := json.MarshalIndent(raw, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, '\n')
			if err := os.WriteFile(path, out, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg.mu.Lock()
			cfg.fileHash, cfg.fileExists = configFileHash(out), true
			cfg.fileCanonical = canonicalJSONValue(raw)
			cfg.warnfKey("config_secrets_reseal", "could not persist re-sealed config secrets; migration retries on the next write")
			cfg.mu.Unlock()

			if err := cfg.ApplySettings(cfg.SettingsSnapshot()); err != nil {
				t.Fatal(err)
			}
			data, err = os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), plain) {
				t.Fatalf("no-op save left client_secret in legacy form: %s", data)
			}
			raw, err = decodeRawObject(data)
			if err != nil {
				t.Fatal(err)
			}
			stored, _ := raw["client_secret"].(string)
			if crypto.SecretNeedsReseal(aead, stored, ConfigClientSecretBinding) {
				t.Fatalf("client_secret %q still needs reseal after no-op save", stored)
			}
			if dec, err := crypto.DecryptSecretBound(aead, stored, ConfigClientSecretBinding); err != nil || dec != plain {
				t.Fatalf("resealed client_secret opens to %q, %v", dec, err)
			}
			if joined := strings.Join(cfg.Warnings(), "\n"); strings.Contains(joined, "retries on the next write") {
				t.Fatalf("stale reseal warning after successful repair: %s", joined)
			}
		})
	}
}

// M1: marker created, directory fsync fails, marker removed,
// removal fsync also fails -> ambiguous, never a plain
// rollback-safe error. When the removal fsync succeeds the
// error is plain and the marker is gone.
func TestMarkCommittedRemovalSyncFailureAmbiguous(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "oauth_config.json")
	marker := ImportJournalCommittedMarkerPath(cfgPath)
	orig := committedMarkerSyncDir
	defer func() { committedMarkerSyncDir = orig }()

	// Every directory fsync fails: creation sync fails, removal
	// succeeds but its sync fails too.
	committedMarkerSyncDir = func(string) error { return errors.New("injected fsync failure") }
	j := &ImportJournal{ConfigPath: cfgPath}
	err := j.MarkCommitted()
	if !errors.Is(err, ErrImportJournalCommitAmbiguous) {
		t.Fatalf("MarkCommitted with failing removal sync = %v, want ErrImportJournalCommitAmbiguous", err)
	}
	if _, serr := os.Lstat(marker); !os.IsNotExist(serr) {
		t.Fatalf("marker still present after un-commit removal: %v", serr)
	}

	// Only the creation sync fails; the removal sync succeeds:
	// plain error, rollback safe, marker absent.
	calls := 0
	committedMarkerSyncDir = func(string) error {
		calls++
		if calls == 1 {
			return errors.New("injected fsync failure")
		}
		return nil
	}
	err = j.MarkCommitted()
	if err == nil || errors.Is(err, ErrImportJournalCommitAmbiguous) {
		t.Fatalf("MarkCommitted with durable removal = %v, want plain error", err)
	}
	if _, serr := os.Lstat(marker); !os.IsNotExist(serr) {
		t.Fatalf("marker present after plain-error un-commit: %v", serr)
	}

	// A non-regular marker is doubt, not a plain error.
	committedMarkerSyncDir = orig
	if err := os.Mkdir(marker, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := j.MarkCommitted(); !errors.Is(err, ErrImportJournalCommitAmbiguous) {
		t.Fatalf("MarkCommitted over directory marker = %v, want ErrImportJournalCommitAmbiguous", err)
	}
}

// Perf precheck ordering: a conflicted save is refused as a
// conflict even when the proposed hash is the public default
// (the bcrypt default check is not reached for a save that
// cannot apply).
func TestApplySettingsConflictPrecedesDefaultPasswordCheck(t *testing.T) {
	cfg, _ := loadNoopRepairConfig(t, mustHash(t, "a-real-password-123"))
	prev := cfg.SettingsSnapshot()
	prev.RootFolderID = "stale-snapshot"
	next := cfg.SettingsSnapshot()
	next.AdminPasswordHash = mustHash(t, DefaultAdminPassword)
	if _, err := cfg.ApplySettingsCAS(prev, next, false); !errors.Is(err, ErrSettingsConflict) {
		t.Fatalf("conflicted ChangeMe save err = %v, want ErrSettingsConflict", err)
	}
}
