package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCleanupStaleUploadTemps(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "upload_123456789")
	fresh := filepath.Join(dir, "upload_987654321")
	other := filepath.Join(dir, "upload_old") // not the CreateTemp numeric shape: never ours
	for _, f := range []string{old, fresh, other} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(other, past, past); err != nil {
		t.Fatal(err)
	}
	cleanupStaleUploadTemps(dir, 24*time.Hour)
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("stale upload temp was not removed")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("fresh upload temp must stay")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("non-upload file must stay")
	}
}
