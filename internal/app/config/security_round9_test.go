package config

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// Round 9 config durability: landed-but-unsynced writes, .bak
// lifecycle, no-op shortcut discharge, journal-pending
// ensureSecrets, and needsRepair normalization width.

// injectSyncFailure replaces configSyncDirFn with a controllable
// failure: failAll fails every directory fsync; armFailAfter(n)
// lets n fsyncs succeed and fails the next one exactly once
// (n=1 lands a persist's main rename after its .bak sync
// succeeded; n=0 fails the .bak sync itself, or a no-bak
// persist's main sync).
type syncFailure struct {
	failAll   bool
	failAfter int
}

func injectSyncFailure(t *testing.T) *syncFailure {
	t.Helper()
	f := &syncFailure{failAfter: -1}
	orig := configSyncDirFn
	configSyncDirFn = func(dir string) error {
		if f.failAll {
			return errors.New("injected dir fsync failure")
		}
		if f.failAfter == 0 {
			f.failAfter = -1
			return errors.New("injected dir fsync failure")
		}
		if f.failAfter > 0 {
			f.failAfter--
		}
		return orig(dir)
	}
	t.Cleanup(func() { configSyncDirFn = orig })
	return f
}

func loadRound9Config(t *testing.T) (*Config, string) {
	t.Helper()
	hash := mustHash(t, "a-real-password-123")
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"folder-id","admin_password_hash":"` + hash + `","client_id":"cid-0","client_secret":"secret-0","redirect_uri":"https://vault.test/cb"}`
	path := writeConfig(t, content)
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, path
}

// M1: every no-op shortcut (settings, OAuth credentials,
// MarkMustChangePassword, export/import preflight) discharges a
// landed-but-unconfirmed write before reporting success.
func TestRound9NoOpShortcutsDischarge(t *testing.T) {
	cfg, path := loadRound9Config(t)
	if err := cfg.MarkMustChangePassword(); err != nil {
		t.Fatal(err)
	}
	f := injectSyncFailure(t)
	f.failAfter = 1 // .bak sync ok, main rename lands, its fsync fails
	err := cfg.ApplyOAuthCredentials("cid-1", "secret-1", "https://vault.test/cb")
	if !IsConfigWriteLanded(err) {
		t.Fatalf("landed apply err = %v, want ErrConfigWriteLanded", err)
	}
	if cfg.ClientID() != "cid-1" {
		t.Fatalf("landed change rolled back in memory: client_id=%q", cfg.ClientID())
	}
	if !cfg.DurabilityPending() {
		t.Fatal("DurabilityPending false after landed write")
	}
	if _, serr := os.Stat(path + ".bak"); serr != nil {
		t.Fatalf(".bak should exist after landed persist: %v", serr)
	}

	f.failAll = true
	if err := cfg.ApplySettings(cfg.SettingsSnapshot()); !errors.Is(err, ErrConfigDurabilityUnconfirmed) {
		t.Fatalf("no-op settings save while unconfirmed: err=%v", err)
	}
	if err := cfg.ApplyOAuthCredentials("cid-1", "secret-1", "https://vault.test/cb"); !errors.Is(err, ErrConfigDurabilityUnconfirmed) {
		t.Fatalf("no-op OAuth save while unconfirmed: err=%v", err)
	}
	if err := cfg.MarkMustChangePassword(); !errors.Is(err, ErrConfigDurabilityUnconfirmed) {
		t.Fatalf("MarkMustChangePassword shortcut while unconfirmed: err=%v", err)
	}
	unlock := cfg.LockWrites()
	err = cfg.VerifyConfigFileUnchanged()
	unlock()
	if !errors.Is(err, ErrConfigDurabilityUnconfirmed) {
		t.Fatalf("VerifyConfigFileUnchanged while unconfirmed: err=%v", err)
	}
	if _, serr := os.Stat(path + ".bak"); serr != nil {
		t.Fatalf(".bak removed before durability confirmed: %v", serr)
	}

	f.failAll = false
	if err := cfg.MarkMustChangePassword(); err != nil {
		t.Fatalf("MarkMustChangePassword after sync recovery: %v", err)
	}
	if cfg.DurabilityPending() {
		t.Fatal("DurabilityPending still true after discharge")
	}
	if _, serr := os.Stat(path + ".bak"); !os.IsNotExist(serr) {
		t.Fatalf(".bak should be cleared after discharge, stat err=%v", serr)
	}
}

// M2: a landed TOTP disable stays disabled in memory and on
// disk; an unrelated persist while fsync still fails writes
// nothing; a caller rollback to the old secret is refused as
// diverged; after ConfirmDurability a deliberate re-enable is
// an ordinary write again.
func TestRound9LandedTOTPDisableAdoptedNotReverted(t *testing.T) {
	cfg, path := loadRound9Config(t)
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	svEnabled, err := cfg.EnableTOTP(secret, 100)
	if err != nil {
		t.Fatal(err)
	}
	f := injectSyncFailure(t)
	f.failAfter = 1
	svDisabled, err := cfg.DisableTOTP()
	if !IsConfigWriteLanded(err) {
		t.Fatalf("landed disable err = %v, want ErrConfigWriteLanded", err)
	}
	if svDisabled != svEnabled+1 || cfg.SessionVersion() != svDisabled {
		t.Fatalf("landed disable sv = %d (enabled %d, live %d)", svDisabled, svEnabled, cfg.SessionVersion())
	}
	if cfg.TOTPSecret() != "" {
		t.Fatal("landed TOTP disable rolled back in memory")
	}
	if data, _ := os.ReadFile(path); strings.Contains(string(data), "totp_secret") {
		t.Fatalf("landed disable not on disk: %s", data)
	}

	// Unrelated persist while the fsync still fails: refused
	// before writing, landed state preserved everywhere.
	f.failAll = true
	if err := cfg.ApplyOAuthCredentials("cid-9", "secret-9", "https://vault.test/cb"); !errors.Is(err, ErrConfigDurabilityUnconfirmed) {
		t.Fatalf("unrelated persist while unconfirmed: err=%v", err)
	}
	if cfg.ClientID() == "cid-9" || cfg.TOTPSecret() != "" {
		t.Fatal("refused unrelated persist mutated memory")
	}
	f.failAll = false

	// Caller rollback (re-installing the exact old secret) is
	// refused as diverged and writes nothing.
	if err := cfg.SetTOTPSecret(secret); !errors.Is(err, ErrLandedStateDiverged) {
		t.Fatalf("rollback of landed disable: err=%v, want ErrLandedStateDiverged", err)
	}
	if cfg.TOTPSecret() != "" {
		t.Fatal("diverged rollback mutated memory")
	}
	if data, _ := os.ReadFile(path); strings.Contains(string(data), "totp_secret") {
		t.Fatalf("diverged rollback rewrote the landed file: %s", data)
	}

	if err := cfg.ConfirmDurability(); err != nil {
		t.Fatalf("ConfirmDurability: %v", err)
	}
	if _, serr := os.Stat(path + ".bak"); !os.IsNotExist(serr) {
		t.Fatalf(".bak should be cleared after confirm, stat err=%v", serr)
	}
	// Deliberate re-enable after confirmation is allowed.
	if err := cfg.SetTOTPSecret(secret); err != nil {
		t.Fatalf("deliberate re-enable after confirm: %v", err)
	}
}

// M2 backstop: if memory somehow diverged from the landed
// state (a rollback this package did not perform), an unrelated
// persist is refused instead of silently reverting the landed
// file, and AdoptLandedState restores memory from the landed
// state and discharges.
func TestRound9DivergedMemoryRefusedAndAdopted(t *testing.T) {
	cfg, path := loadRound9Config(t)
	f := injectSyncFailure(t)
	f.failAfter = 1
	if err := cfg.ApplyOAuthCredentials("cid-1", "secret-1", "https://vault.test/cb"); !IsConfigWriteLanded(err) {
		t.Fatalf("landed apply err = %v", err)
	}
	// Simulate a caller rollback of the landed change.
	cfg.mu.Lock()
	cfg.clientID, cfg.clientSecret = "cid-0", "secret-0"
	cfg.mu.Unlock()

	next := cfg.SettingsSnapshot()
	next.RootFolderID = "other-folder"
	if err := cfg.ApplySettings(next); !errors.Is(err, ErrLandedStateDiverged) {
		t.Fatalf("unrelated persist from diverged memory: err=%v, want ErrLandedStateDiverged", err)
	}
	if data, _ := os.ReadFile(path); !strings.Contains(string(data), `"cid-1"`) {
		t.Fatalf("landed file silently reverted: %s", data)
	}
	if err := cfg.ConfirmDurability(); !errors.Is(err, ErrLandedStateDiverged) {
		t.Fatalf("ConfirmDurability from diverged memory: err=%v", err)
	}
	if err := cfg.AdoptLandedState(); err != nil {
		t.Fatalf("AdoptLandedState: %v", err)
	}
	if cfg.ClientID() != "cid-1" || cfg.ClientSecret() != "secret-1" {
		t.Fatalf("adopted state = %q/%q, want landed credentials", cfg.ClientID(), cfg.ClientSecret())
	}
	if cfg.DurabilityPending() {
		t.Fatal("DurabilityPending after adopt+discharge")
	}
	// The unrelated change now applies on top of the landed state.
	next = cfg.SettingsSnapshot()
	next.RootFolderID = "other-folder"
	if err := cfg.ApplySettings(next); err != nil {
		t.Fatalf("unrelated persist after adopt: %v", err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"cid-1"`) || !strings.Contains(string(data), `"other-folder"`) {
		t.Fatalf("persist after adopt lost landed state: %s", data)
	}
}

// M2: a landed session bump and a landed TOTP counter consume
// stay live; the counter is not replayable.
func TestRound9LandedBumpAndCounterKept(t *testing.T) {
	cfg, _ := loadRound9Config(t)
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if _, err := cfg.EnableTOTP(secret, 100); err != nil {
		t.Fatal(err)
	}
	f := injectSyncFailure(t)
	f.failAfter = 0 // no-bak counter persist: main sync fails
	if got := cfg.ConsumeTOTPCounterResult(101, TOTPSecretHash(secret)); got != TOTPPersistFailed {
		t.Fatalf("landed consume result = %v, want TOTPPersistFailed", got)
	}
	if _, counter := cfg.TOTPState(); counter != 101 {
		t.Fatalf("landed counter rolled back to %d", counter)
	}
	if got := cfg.ConsumeTOTPCounterResult(101, TOTPSecretHash(secret)); got != TOTPReplayOrMismatch {
		t.Fatalf("replay of landed counter result = %v", got)
	}
	if err := cfg.ConfirmDurability(); err != nil {
		t.Fatal(err)
	}
	if got := cfg.ConsumeTOTPCounterResult(102, TOTPSecretHash(secret)); got != TOTPConsumed {
		t.Fatalf("consume after confirm = %v", got)
	}

	svBefore := cfg.SessionVersion()
	f.failAfter = 1
	sv, err := cfg.BumpSessionVersion()
	if !IsConfigWriteLanded(err) || sv != svBefore+1 || cfg.SessionVersion() != sv {
		t.Fatalf("landed bump sv=%d err=%v live=%d", sv, err, cfg.SessionVersion())
	}
	if err := cfg.ConfirmDurability(); err != nil {
		t.Fatal(err)
	}
}

// M3: a .bak whose rename landed but fsync failed (required
// mode) stops the persist before the main write, is NOT a
// landed main change (memory rolls back), and is flagged for
// verified removal by the next no-op save.
func TestRound9BakLandedSyncFailureFlagged(t *testing.T) {
	cfg, path := loadRound9Config(t)
	f := injectSyncFailure(t)
	f.failAfter = 0 // .bak sync fails after its rename landed
	err := cfg.ApplyOAuthCredentials("cid-1", "secret-1", "https://vault.test/cb")
	if err == nil || IsConfigWriteLanded(err) {
		t.Fatalf(".bak-landed apply err = %v, want plain failure", err)
	}
	if cfg.ClientID() != "cid-0" {
		t.Fatalf("main change not rolled back after .bak failure: %q", cfg.ClientID())
	}
	if _, serr := os.Stat(path + ".bak"); serr != nil {
		t.Fatalf("landed .bak should exist: %v", serr)
	}
	if !cfg.DurabilityPending() {
		t.Fatal("pending .bak removal not flagged")
	}
	f.failAll = true
	if err := cfg.ApplyOAuthCredentials("cid-0", "secret-0", "https://vault.test/cb"); err == nil {
		t.Fatal("no-op save succeeded while .bak durability unconfirmed")
	}
	f.failAll = false
	if err := cfg.ApplyOAuthCredentials("cid-0", "secret-0", "https://vault.test/cb"); err != nil {
		t.Fatalf("no-op save after sync recovery: %v", err)
	}
	if _, serr := os.Stat(path + ".bak"); !os.IsNotExist(serr) {
		t.Fatalf(".bak should be cleared, stat err=%v", serr)
	}
}

// M3: a non-landed main rename failure after the .bak was
// written still flags the .bak for verified removal.
func TestRound9MainRenameFailureFlagsBak(t *testing.T) {
	cfg, path := loadRound9Config(t)
	orig := configSyncDirFn
	sabotaged := false
	configSyncDirFn = func(dir string) error {
		if !sabotaged {
			sabotaged = true
			// .bak just landed and synced; replace the main
			// file with a directory so the main rename fails
			// without landing.
			if err := os.Remove(path); err != nil {
				t.Error(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Error(err)
			}
		}
		return orig(dir)
	}
	t.Cleanup(func() { configSyncDirFn = orig })
	err := cfg.ApplyOAuthCredentials("cid-1", "secret-1", "https://vault.test/cb")
	if err == nil || IsConfigWriteLanded(err) {
		t.Fatalf("main-rename-failure apply err = %v, want plain failure", err)
	}
	if cfg.ClientID() != "cid-0" {
		t.Fatalf("memory not rolled back: %q", cfg.ClientID())
	}
	if _, serr := os.Stat(path + ".bak"); serr != nil {
		t.Fatalf(".bak should exist: %v", serr)
	}
	if !cfg.DurabilityPending() {
		t.Fatal("pending .bak removal not flagged after main rename failure")
	}
	// Restore the main file from the .bak bytes (the fingerprint
	// baseline) and let a no-op save discharge the copy.
	bak, rerr := os.ReadFile(path + ".bak")
	if rerr != nil {
		t.Fatal(rerr)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bak, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplyOAuthCredentials("cid-0", "secret-0", "https://vault.test/cb"); err != nil {
		t.Fatalf("no-op discharge after restore: %v", err)
	}
	if _, serr := os.Stat(path + ".bak"); !os.IsNotExist(serr) {
		t.Fatalf(".bak should be cleared, stat err=%v", serr)
	}
}

// M3: Load cleans a stale .bak only when the main config is
// valid; a missing or corrupt main config preserves it (and a
// missing main config refuses to mint fresh keys over it).
func TestRound9LoadStaleBakCleanup(t *testing.T) {
	hash := mustHash(t, "a-real-password-123")
	valid := configWithHash(hash)

	t.Run("valid main removes stale bak", func(t *testing.T) {
		path := writeConfig(t, valid)
		t.Setenv("APP_DOMAIN", "")
		t.Setenv("TOKEN_ENCRYPTION_KEY", "")
		if err := os.WriteFile(path+".bak", []byte(`{"secret_key":"old"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, serr := os.Stat(path + ".bak"); !os.IsNotExist(serr) {
			t.Fatalf("stale .bak not removed at load, stat err=%v", serr)
		}
		if cfg.DurabilityPending() {
			t.Fatal("DurabilityPending after clean stale-.bak removal")
		}
	})

	t.Run("missing main refuses and preserves bak", func(t *testing.T) {
		path := writeConfig(t, "")
		t.Setenv("APP_DOMAIN", "")
		t.Setenv("TOKEN_ENCRYPTION_KEY", "")
		if err := os.WriteFile(path+".bak", []byte(valid), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), ".bak") {
			t.Fatalf("Load with missing main + .bak err = %v", err)
		}
		if _, serr := os.Stat(path + ".bak"); serr != nil {
			t.Fatalf(".bak not preserved: %v", serr)
		}
		if _, serr := os.Stat(path); !os.IsNotExist(serr) {
			t.Fatalf("fresh main minted over .bak, stat err=%v", serr)
		}
	})

	t.Run("corrupt main preserves bak", func(t *testing.T) {
		path := writeConfig(t, "{not json")
		t.Setenv("APP_DOMAIN", "")
		t.Setenv("TOKEN_ENCRYPTION_KEY", "")
		if err := os.WriteFile(path+".bak", []byte(valid), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatal("Load of corrupt config succeeded")
		}
		if _, serr := os.Stat(path + ".bak"); serr != nil {
			t.Fatalf(".bak not preserved: %v", serr)
		}
	})

	t.Run("bak directory left and flagged", func(t *testing.T) {
		path := writeConfig(t, valid)
		t.Setenv("APP_DOMAIN", "")
		t.Setenv("TOKEN_ENCRYPTION_KEY", "")
		if err := os.Mkdir(path+".bak", 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+".bak/keep", []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.DurabilityPending() {
			t.Fatal("non-regular .bak not flagged pending")
		}
		if _, serr := os.Stat(path + ".bak"); serr != nil {
			t.Fatalf(".bak directory removed: %v", serr)
		}
	})
}

// Low: discharge verification failure names the mismatch (no
// "<nil>") and keeps the .bak.
func TestRound9DischargeVerifyMismatch(t *testing.T) {
	cfg, path := loadRound9Config(t)
	f := injectSyncFailure(t)
	f.failAfter = 1
	if err := cfg.ApplyOAuthCredentials("cid-1", "secret-1", "https://vault.test/cb"); !IsConfigWriteLanded(err) {
		t.Fatalf("landed apply err = %v", err)
	}
	// External tamper after the landed write.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"cid-1"`, `"cid-x"`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	err = cfg.ConfirmDurability()
	if err == nil || !strings.Contains(err.Error(), "does not match") || strings.Contains(err.Error(), "<nil>") {
		t.Fatalf("ConfirmDurability over tampered file err = %v", err)
	}
	if _, serr := os.Stat(path + ".bak"); serr != nil {
		t.Fatalf(".bak removed despite verify mismatch: %v", serr)
	}
	if !cfg.DurabilityPending() {
		t.Fatal("pending .bak removal cleared despite verify mismatch")
	}
}

// Low: ensureSecrets writes nothing while a journal is pending
// — best-effort migration waits, essential minting fails closed.
func TestRound9EnsureSecretsJournalPending(t *testing.T) {
	cfg, path := loadRound9Config(t)
	cfg.mu.Lock()
	cfg.journalPending = true
	cfg.mu.Unlock()

	// Best-effort: plaintext client_secret reseal is skipped.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := decodeRawObject(data)
	if err != nil {
		t.Fatal(err)
	}
	raw["client_secret"] = "secret-0"
	plain, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ensureSecrets(); err != nil {
		t.Fatalf("best-effort ensureSecrets while journal pending: %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(plain) {
		t.Fatalf("ensureSecrets wrote while journal pending: %s", after)
	}

	// Essential: a missing secret_key must not be minted into
	// a file a journal rollback may discard.
	delete(raw, "secret_key")
	plain, err = json.MarshalIndent(raw, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.mu.Lock()
	cfg.secretKey = "SUPER_SECRET_SECURITY_KEY_CHANGE_ME"
	cfg.mu.Unlock()
	if err := cfg.ensureSecrets(); !errors.Is(err, ErrJournalPending) {
		t.Fatalf("essential ensureSecrets while journal pending err = %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(plain) {
		t.Fatalf("essential ensureSecrets wrote while journal pending: %s", after)
	}
}

// Low: needsRepairLocked is as wide as persist normalization
// for keys present in the file (legacy spellings, padded
// identifiers, stale TOTP counter), so a no-op save repairs
// them instead of skipping.
func TestRound9NoOpSaveRepairsLegacySpellings(t *testing.T) {
	hash := mustHash(t, "a-real-password-123")
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":" folder-id ","admin_password_hash":"` + hash + `","session_version":"3","admin_domain_only":"yes","account_storage_cap_bytes":"1073741824","totp_last_counter":42}`
	path := writeConfig(t, content)
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplySettings(cfg.SettingsSnapshot()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := decodeRawObject(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["session_version"].(interface{ Int64() (int64, error) }); !ok {
		// decodeRawObject numbers are json.Number; a string
		// spelling would be a plain string here.
		if _, isString := raw["session_version"].(string); isString {
			t.Fatalf("session_version still a string: %s", data)
		}
	}
	if raw["root_folder_id"] != "folder-id" {
		t.Fatalf("root_folder_id not repaired: %v", raw["root_folder_id"])
	}
	if raw["admin_domain_only"] != true {
		t.Fatalf("admin_domain_only not repaired: %v", raw["admin_domain_only"])
	}
	if _, isString := raw["account_storage_cap_bytes"].(string); isString {
		t.Fatalf("account_storage_cap_bytes still a string: %s", data)
	}
	if _, present := raw["totp_last_counter"]; present {
		t.Fatalf("stale totp_last_counter not cleared: %s", data)
	}
}

// M2: a landed password change (settings apply with session
// bump) stays live; an unrelated persist after sync recovery
// preserves the new hash instead of reverting it.
func TestRound9LandedPasswordChangePreserved(t *testing.T) {
	cfg, path := loadRound9Config(t)
	prev := cfg.SettingsSnapshot()
	next := prev
	next.AdminPasswordHash = mustHash(t, "a-new-password-456")
	f := injectSyncFailure(t)
	f.failAfter = 1
	sv, err := cfg.ApplySettingsCAS(prev, next, true)
	if !IsConfigWriteLanded(err) {
		t.Fatalf("landed password change err = %v", err)
	}
	if cfg.AdminPasswordHash() != next.AdminPasswordHash || cfg.SessionVersion() != sv {
		t.Fatal("landed password change rolled back in memory")
	}
	// Unrelated persist once sync recovers: pre-discharge, then
	// write on top of the landed state.
	if err := cfg.ApplyOAuthCredentials("cid-2", "secret-2", "https://vault.test/cb"); err != nil {
		t.Fatalf("unrelated persist after landed password change: %v", err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), next.AdminPasswordHash) || !strings.Contains(string(data), `"cid-2"`) {
		t.Fatalf("unrelated persist reverted landed password change: %s", data)
	}
	if cfg.DurabilityPending() {
		t.Fatal("DurabilityPending after discharge+unrelated persist")
	}
}

// M2: a landed logout revocation stays revoked.
func TestRound9LandedRevokeKept(t *testing.T) {
	cfg, _ := loadRound9Config(t)
	f := injectSyncFailure(t)
	f.failAfter = 1
	exp := int64(9999999999)
	if err := cfg.RevokeJTI("jti-landed", exp); !IsConfigWriteLanded(err) {
		t.Fatalf("landed revoke err = %v", err)
	}
	if !cfg.IsTokenRevoked("jti-landed") {
		t.Fatal("landed revocation rolled back")
	}
	if err := cfg.ConfirmDurability(); err != nil {
		t.Fatal(err)
	}
	if !cfg.IsTokenRevoked("jti-landed") {
		t.Fatal("revocation lost after confirm")
	}
}

// M3/ensureSecrets: a best-effort reseal that lands unsynced
// still loads, tracks durability, and discharges on the next
// no-op save; an essential mint that lands unsynced fails Load
// with the landed error and the next Load reads the same keys.
func TestRound9EnsureSecretsLanded(t *testing.T) {
	hash := mustHash(t, "a-real-password-123")
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"folder-id","admin_password_hash":"` + hash + `","client_secret":"GOCSPX-plaintext"}`
	path := writeConfig(t, content)
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("TOKEN_ENCRYPTION_KEY", "")
	f := injectSyncFailure(t)
	f.failAfter = 0 // ensureSecrets write lands, fsync fails
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("best-effort landed reseal Load: %v", err)
	}
	if !cfg.DurabilityPending() {
		t.Fatal("best-effort landed reseal not tracked pending")
	}
	if data, _ := os.ReadFile(path); strings.Contains(string(data), "GOCSPX-plaintext") {
		t.Fatalf("reseal did not land: %s", data)
	}
	if err := cfg.ApplySettings(cfg.SettingsSnapshot()); err != nil {
		t.Fatalf("no-op discharge after landed reseal: %v", err)
	}
	if cfg.DurabilityPending() {
		t.Fatal("DurabilityPending after no-op discharge")
	}

	// Essential mint on a fresh install.
	path2 := writeConfig(t, "")
	f.failAfter = 0
	if _, err := Load(path2); !IsConfigWriteLanded(err) {
		t.Fatalf("essential landed mint Load err = %v, want ErrConfigWriteLanded", err)
	}
	cfg2, err := Load(path2)
	if err != nil {
		t.Fatalf("reload after landed mint: %v", err)
	}
	if len(cfg2.SecretKey()) < 32 || cfg2.TokenKey() == "" {
		t.Fatal("landed minted keys not read back on reload")
	}
}

// Low: security state present in memory but absent from the
// file (session version, denylist) is a no-op repair, while
// absent default keys alone are not.
func TestRound9NoOpSaveRepairsAbsentSecurityKeys(t *testing.T) {
	cfg, path := loadRound9Config(t)
	if _, err := cfg.BumpSessionVersion(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.RevokeJTI("jti-absent", 9999999999); err != nil {
		t.Fatal(err)
	}
	// Simulate a file that lost the security keys while the
	// fingerprint baseline matches it.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := decodeRawObject(data)
	if err != nil {
		t.Fatal(err)
	}
	delete(raw, "session_version")
	delete(raw, "revoked_jtis")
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
	cfg.mu.Unlock()

	if err := cfg.ApplySettings(cfg.SettingsSnapshot()); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"session_version"`) || !strings.Contains(string(data), "jti-absent") {
		t.Fatalf("no-op save did not restore absent security keys: %s", data)
	}
}
