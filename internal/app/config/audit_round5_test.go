package config

import (
	"os"
	"path/filepath"
	"testing"
)

// Round 5 #2: path envs (BASE_DIR/CREDENTIALS_DIR/UPLOAD_TMP_DIR)
// are trimmed, and whitespace-only counts as unset — like every
// other env override. CONFIG_PATH is covered in package app.
func TestPathEnvTrimmedAndWhitespaceUnset(t *testing.T) {
	dir := t.TempDir()
	credDir := filepath.Join(dir, "creds")
	uploadDir := filepath.Join(dir, "uploads")
	path := filepath.Join(dir, "oauth_config.json")
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"abc"}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// Surrounding whitespace is trimmed off real values.
	t.Setenv("BASE_DIR", "  "+dir+"\t")
	t.Setenv("CREDENTIALS_DIR", "\t"+credDir+"  ")
	t.Setenv("UPLOAD_TMP_DIR", " "+uploadDir+" ")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BaseDir() != dir {
		t.Fatalf("BaseDir = %q, want trimmed %q", cfg.BaseDir(), dir)
	}
	if cfg.CredentialsDir() != credDir {
		t.Fatalf("CredentialsDir = %q, want trimmed %q", cfg.CredentialsDir(), credDir)
	}
	if cfg.UploadTmpDir() != uploadDir {
		t.Fatalf("UploadTmpDir = %q, want trimmed %q", cfg.UploadTmpDir(), uploadDir)
	}
	if cfg.StaticDir() != filepath.Join(dir, "static") {
		t.Fatalf("StaticDir = %q, want under trimmed BASE_DIR", cfg.StaticDir())
	}

	// Whitespace-only counts as unset: BASE_DIR falls back to the
	// executable/cwd default, CREDENTIALS_DIR to <base>/credentials,
	// UPLOAD_TMP_DIR to /tmp.
	t.Setenv("BASE_DIR", "  \t ")
	t.Setenv("CREDENTIALS_DIR", "   ")
	t.Setenv("UPLOAD_TMP_DIR", "\t ")
	cfg, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BaseDir() == "" || cfg.BaseDir() == "  \t " {
		t.Fatalf("BaseDir = %q, want fallback default", cfg.BaseDir())
	}
	if want := filepath.Join(cfg.BaseDir(), "credentials"); cfg.CredentialsDir() != want {
		t.Fatalf("CredentialsDir = %q, want default %q", cfg.CredentialsDir(), want)
	}
	if cfg.UploadTmpDir() != "/tmp" {
		t.Fatalf("UploadTmpDir = %q, want /tmp default", cfg.UploadTmpDir())
	}
}
