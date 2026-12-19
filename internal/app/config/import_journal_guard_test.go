package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// RemoveAndSyncDir removes the file, tolerates an already-absent
// path (durable absence), and surfaces real removal failures.
func TestRemoveAndSyncDir(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.bak")
	if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveAndSyncDir(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file survived RemoveAndSyncDir (err=%v)", err)
	}
	if err := RemoveAndSyncDir(path); err != nil {
		t.Fatalf("removing absent file: %v", err)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(filepath.Join(sub, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RemoveAndSyncDir(sub); err == nil {
		t.Fatal("removing non-empty directory succeeded")
	}
}

// A journal whose marshaled snapshot exceeds the recovery read
// cap is refused before anything is written (or cleaned up):
// writing it would brick the next startup, whose recovery
// refuses to read an oversized journal.
func TestWriteImportJournalTooLarge(t *testing.T) {
	dir := t.TempDir()
	credDir := filepath.Join(dir, "credentials")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "oauth_config.json")
	// 49 MiB of snapshot base64-inflates past the 64 MiB cap.
	journal := &ImportJournal{
		ConfigPath:     cfgPath,
		ConfigExists:   true,
		Config:         make([]byte, 49<<20),
		TokensPath:     filepath.Join(credDir, "oauth_tokens.json"),
		CredentialsDir: credDir,
	}
	if err := ValidateImportJournalSize(journal); !errors.Is(err, ErrImportJournalTooLarge) {
		t.Fatalf("ValidateImportJournalSize = %v, want ErrImportJournalTooLarge", err)
	}
	// A stale committed marker must survive the refused write:
	// the size guard runs before any mutation.
	markerPath := ImportJournalCommittedMarkerPath(cfgPath)
	if err := os.WriteFile(markerPath, []byte("committed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteImportJournal(journal); !errors.Is(err, ErrImportJournalTooLarge) {
		t.Fatalf("WriteImportJournal = %v, want ErrImportJournalTooLarge", err)
	}
	if _, err := os.Stat(ImportJournalPath(cfgPath)); !os.IsNotExist(err) {
		t.Fatalf("oversized journal was written (err=%v)", err)
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("stale marker removed by refused write: %v", err)
	}
}

// Folded duplicates of a snapshot name are all probed: a
// non-service-account "SA.json" shadowing the snapshot's
// "sa.json" refuses the restore instead of being left behind,
// while folded duplicates that are both service accounts (the
// restore removes one, writes the other) pass.
func TestCheckServiceAccountRestoreFoldedDuplicate(t *testing.T) {
	sa := []byte(`{"type":"service_account","client_email":"a@example.com"}`)
	nonSA := []byte(`{"type":"other"}`)
	write := func(dir, name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	coexist := func(dir string) bool {
		entries, err := os.ReadDir(dir)
		return err == nil && len(entries) == 2
	}

	dir := t.TempDir()
	write(dir, "SA.json", nonSA)
	write(dir, "sa.json", sa)
	if !coexist(dir) {
		t.Skip("case-insensitive filesystem: folded duplicates cannot coexist")
	}
	if err := checkServiceAccountRestore(dir, map[string][]byte{"sa.json": sa}); err == nil {
		t.Fatal("non-SA folded duplicate of snapshot name accepted")
	}

	dir = t.TempDir()
	write(dir, "SA.json", sa)
	write(dir, "sa.json", sa)
	if !coexist(dir) {
		t.Skip("case-insensitive filesystem: folded duplicates cannot coexist")
	}
	if err := checkServiceAccountRestore(dir, map[string][]byte{"sa.json": sa}); err != nil {
		t.Fatalf("both-SA folded duplicates refused: %v", err)
	}
}
