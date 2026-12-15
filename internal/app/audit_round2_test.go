package app

import (
	"os"
	"path/filepath"
	"testing"
)

// Startup stale secret-temp cleanup removes atomic-write debris
// (config/token/SA temps, backup trial configs) but never real state
// files or .bak copies.
func TestCleanupStaleSecretTemps(t *testing.T) {
	dir := t.TempDir()
	credDir := filepath.Join(dir, "credentials")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	remove := []string{
		filepath.Join(dir, ".oauth_config.json.tmp-123456"),
		filepath.Join(dir, ".import-check-789"),
		filepath.Join(credDir, ".oauth_tokens.json.tmp-abcdef"),
		filepath.Join(credDir, ".sa.json.tmp-xyz"),
	}
	keep := []string{
		filepath.Join(dir, "oauth_config.json"),
		filepath.Join(dir, "oauth_config.json.bak"),
		filepath.Join(dir, "oauth_config.json.lock"),
		filepath.Join(credDir, "oauth_tokens.json"),
		filepath.Join(credDir, "sa.json"),
		filepath.Join(credDir, "notes.txt"),
		filepath.Join(dir, ".notes.tmp-1"),
		filepath.Join(dir, ".other.json.tmp-abc"),
		filepath.Join(credDir, ".audit.log.tmp-abc"),
	}
	for _, f := range append(append([]string{}, remove...), keep...) {
		if err := os.WriteFile(f, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cleanupStaleSecretTemps(filepath.Join(dir, "oauth_config.json"), credDir)
	for _, f := range remove {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("stale secret temp %s not removed", filepath.Base(f))
		}
	}
	for _, f := range keep {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("state file %s must stay: %v", filepath.Base(f), err)
		}
	}
}
