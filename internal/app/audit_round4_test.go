package app

import (
	"os"
	"path/filepath"
	"testing"
)

// Round 4 #5: startup cleanup removes staged ".sa-delete-*"
// service-account copies from the credentials dir (a crash mid
// account-deletion must not leave a private key staged aside), but
// only that exact shape and only there.
func TestCleanupStaleSADeleteTemps(t *testing.T) {
	dir := t.TempDir()
	credDir := filepath.Join(dir, "credentials")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	remove := []string{
		filepath.Join(credDir, ".sa-delete-123456"),
		filepath.Join(credDir, ".sa-delete-abcdef"),
	}
	keep := []string{
		filepath.Join(credDir, ".sa-delete-keep_me"), // not CreateTemp shape
		filepath.Join(credDir, ".sa-delete-"),        // empty suffix
		filepath.Join(credDir, "sa.json"),
		filepath.Join(dir, ".sa-delete-123456"), // config dir: not staged there
	}
	for _, f := range append(append([]string{}, remove...), keep...) {
		if err := os.WriteFile(f, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cleanupStaleSecretTemps(filepath.Join(dir, "oauth_config.json"), credDir)
	for _, f := range remove {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("staged SA delete temp %s not removed", f)
		}
	}
	for _, f := range keep {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("file %s must stay: %v", f, err)
		}
	}
	// Same-dir layout (credentials == config dir): still cleaned.
	same := t.TempDir()
	staged := filepath.Join(same, ".sa-delete-999")
	if err := os.WriteFile(staged, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanupStaleSecretTemps(filepath.Join(same, "oauth_config.json"), same)
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Error("same-dir staged SA delete temp not removed")
	}
}
