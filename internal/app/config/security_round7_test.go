package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// M1: an initial marker open failure that is not EEXIST must be
// classified by marker existence: a marker path whose parent is
// a regular file (ENOTDIR, existence undecidable) is ambiguous,
// never the plain "durably absent, rollback safe" error.
func TestMarkCommittedOpenErrorClassification(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	j := &ImportJournal{ConfigPath: filepath.Join(blocker, "oauth_config.json")}
	err := j.MarkCommitted()
	if !errors.Is(err, ErrImportJournalCommitAmbiguous) {
		t.Fatalf("ENOTDIR marker open: err=%v, want ambiguous", err)
	}
	// Absent marker in a writable dir: creates and succeeds.
	j2 := &ImportJournal{ConfigPath: filepath.Join(dir, "oauth_config.json")}
	if err := j2.MarkCommitted(); err != nil {
		t.Fatalf("fresh marker: %v", err)
	}
	// Existing marker: idempotent success.
	if err := j2.MarkCommitted(); err != nil {
		t.Fatalf("existing marker: %v", err)
	}
}

// M2: a persist whose rename lands but directory fsync fails
// adopts the landed fingerprint, so the NEXT persist does not
// refuse its own write as an external change forever.
func TestPersistLandedRenameSyncFailureAdoptsFingerprint(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t-token-0123456789abcdef01234567","root_folder_id":"root-a"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	orig := configSyncDirFn
	fail := true
	configSyncDirFn = func(dir string) error {
		if fail {
			fail = false
			return errors.New("injected dir fsync failure")
		}
		return orig(dir)
	}
	defer func() { configSyncDirFn = orig }()
	unlock := cfg.LockWrites()
	err = cfg.ApplyOAuthCredentialsLocked("cid-1", "secret-1", "https://example.com/cb")
	unlock()
	if err == nil {
		t.Fatal("expected sync failure error")
	}
	// Caller rolls back in memory; here simply retry the same
	// apply: it must not refuse as external change.
	unlock = cfg.LockWrites()
	err = cfg.ApplyOAuthCredentialsLocked("cid-2", "secret-2", "https://example.com/cb")
	unlock()
	if err != nil {
		t.Fatalf("persist after landed rename refused: %v", err)
	}
}

// Combined TOTP mutators: replay refuses without mutation;
// fresh counter lands with the mutation in one persist.
func TestCombinedTOTPMutators(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t-token-0123456789abcdef01234567","root_folder_id":"root-a"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if _, err := cfg.EnableTOTP(secret, 100); err != nil {
		t.Fatal(err)
	}
	hash := TOTPSecretHash(secret)
	unlock := cfg.LockWrites()
	if _, err := cfg.BumpSessionVersionWithTOTPLocked(100, true, hash); !errors.Is(err, ErrTOTPReplay) {
		t.Fatalf("replay bump: err=%v", err)
	}
	svBefore := cfg.SessionVersion()
	if _, err := cfg.BumpSessionVersionWithTOTPLocked(101, true, hash); err != nil {
		t.Fatalf("fresh bump: %v", err)
	}
	if cfg.SessionVersion() != svBefore+1 {
		t.Fatal("bump did not land")
	}
	if err := cfg.ApplyOAuthCredentialsWithTOTPLocked("c", "s", "https://example.com/cb", 101, true, hash); !errors.Is(err, ErrTOTPReplay) {
		t.Fatalf("replay creds: err=%v", err)
	}
	if _, err := cfg.DisableTOTPWithTOTPLocked(102, true, hash); err != nil {
		t.Fatalf("disable: %v", err)
	}
	unlock()
	if cfg.totpSecret != "" {
		t.Fatal("TOTP still enabled")
	}
}
