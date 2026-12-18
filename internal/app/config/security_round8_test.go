package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// M1: a landed-but-unsynced persist must not let the retry of
// the same mutation succeed via the canonical no-op skip
// until a directory fsync actually succeeds, and the .bak it
// wrote must be cleared once durability is confirmed.
func TestPersistDurabilityPendingNoOpRetry(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t-token-0123456789abcdef01234567","root_folder_id":"root-a"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	orig := configSyncDirFn
	failSync := true
	configSyncDirFn = func(dir string) error {
		if failSync {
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
	if _, serr := os.Stat(path + ".bak"); serr != nil {
		t.Fatalf(".bak should exist after landed persist: %v", serr)
	}
	// Retry the same mutation while sync still fails: the
	// canonical no-op must refuse, not report success on a
	// rename a crash can undo.
	unlock = cfg.LockWrites()
	err = cfg.ApplyOAuthCredentialsLocked("cid-1", "secret-1", "https://example.com/cb")
	unlock()
	if err == nil {
		t.Fatal("no-op retry succeeded while durability unconfirmed")
	}
	// Sync recovers: retry succeeds and clears the .bak.
	failSync = false
	unlock = cfg.LockWrites()
	err = cfg.ApplyOAuthCredentialsLocked("cid-1", "secret-1", "https://example.com/cb")
	unlock()
	if err != nil {
		t.Fatalf("retry after sync recovery: %v", err)
	}
	if _, serr := os.Stat(path + ".bak"); !os.IsNotExist(serr) {
		t.Fatalf(".bak should be cleared after durability confirmed, stat err=%v", serr)
	}
}

// M2: marker absent + directory fsync failure is ambiguous,
// never the plain rollback-safe error.
func TestMarkCommittedAbsentMarkerSyncFailureAmbiguous(t *testing.T) {
	dir := t.TempDir()
	// Make the initial open fail non-EEXIST with the marker
	// absent: a read-only directory (EACCES on create).
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(ro, 0o700)
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	j := &ImportJournal{ConfigPath: filepath.Join(ro, "oauth_config.json")}
	orig := committedMarkerSyncDir
	committedMarkerSyncDir = func(string) error {
		return errors.New("injected dir fsync failure")
	}
	defer func() { committedMarkerSyncDir = orig }()
	err := j.MarkCommitted()
	if !errors.Is(err, ErrImportJournalCommitAmbiguous) {
		t.Fatalf("absent marker + sync failure: err=%v, want ambiguous", err)
	}
	// With sync working, the same absent-marker failure is
	// plain (durable absence confirmed).
	committedMarkerSyncDir = orig
	err = j.MarkCommitted()
	if err == nil || errors.Is(err, ErrImportJournalCommitAmbiguous) {
		t.Fatalf("absent marker + sync ok: err=%v, want plain error", err)
	}
}

// Canonical fingerprint: native persist-map shapes must
// fingerprint identically to their decoded JSON forms (the
// round-trip removal must not break the no-op skip).
func TestCanonicalJSONValueNativeShapes(t *testing.T) {
	native := map[string]interface{}{
		"session_version": int64(7),
		"cap":             int64(1) << 40,
		"enabled":         true,
		"name":            "x",
		"revoked_jtis":    map[string]int64{"a": 123, "b": 456},
	}
	decoded, err := decodeRawObject([]byte(
		`{"session_version":7.0,"cap":1099511627776,"enabled":true,"name":"x","revoked_jtis":{"b":456,"a":123}}`))
	if err != nil {
		t.Fatal(err)
	}
	if canonicalJSONValue(native) != canonicalJSONValue(decoded) {
		t.Fatal("native and decoded canonical fingerprints differ")
	}
}
