package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Shared URL canonicalizer: trim/case/default-port canonicalize;
// userinfo, bad/empty port, embedded whitespace, fragments reject.
func TestCanonicalHTTPURLRound3(t *testing.T) {
	good := map[string]string{
		"  HTTPS://API.Example.COM.:443/base/  ": "https://api.example.com/base",
		"http://example.com:80":                  "http://example.com",
		"https://example.com:8443":               "https://example.com:8443",
		"http://[::1]:3098":                      "http://[::1]:3098",
		"":                                       "",
	}
	for in, want := range good {
		got, err := CanonicalOriginURL(in)
		if err != nil || got != want {
			t.Errorf("CanonicalOriginURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"https://user:pass@example.com",
		"https://example.com:99999",
		"https://example.com:0",
		"https://example.com:",
		"https://exa mple.com",
		"https://example.com/#frag",
		"https://example.com/?q=1",
		"ftp://example.com",
		"example.com",
		"https://under_score.example.com",
	} {
		if got, err := CanonicalOriginURL(in); err == nil {
			t.Errorf("CanonicalOriginURL(%q) = %q, want error", in, got)
		}
	}
	if _, err := CanonicalRedirectURL("http://example.com/cb"); err == nil {
		t.Error("http non-loopback redirect accepted")
	}
	if got, err := CanonicalRedirectURL(" http://LOCALHOST:8080/cb "); err != nil || got != "http://localhost:8080/cb" {
		t.Errorf("loopback redirect = %q, %v", got, err)
	}
	if got, err := CanonicalRedirectURL("https://Example.com:443/cb?x=1"); err != nil || got != "https://example.com/cb?x=1" {
		t.Errorf("redirect = %q, %v", got, err)
	}
	// BIND zone IDs.
	if got, err := canonicalBindAddr("[fe80::1%25eth0]"); err != nil || got != "fe80::1%eth0" {
		t.Errorf("bind zone = %q, %v", got, err)
	}
	if got, err := canonicalBindAddr("fe80::1%eth0"); err != nil || got != "fe80::1%eth0" {
		t.Errorf("bind zone bare = %q, %v", got, err)
	}
	if _, err := canonicalBindAddr("127.0.0.1%eth0"); err == nil {
		t.Error("IPv4 zone accepted")
	}
	// Env values go through the same canonicalizer.
	t.Setenv("BACKEND_URL", "https://user@example.com")
	if err := validateEnv(); err == nil {
		t.Error("validateEnv accepted userinfo BACKEND_URL")
	}
	t.Setenv("BACKEND_URL", " https://API.example.com:443/ ")
	if err := validateEnv(); err != nil {
		t.Errorf("validateEnv rejected canonicalizable BACKEND_URL: %v", err)
	}
}

// Symlinked config: resolved once, writes go through to the target,
// the link itself survives.
func TestConfigSymlinkWriteThrough(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	target := filepath.Join(dir, "real", "oauth_config.json")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	content := `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t-token-0123456789abcdef01234567","root_folder_id":"root-a"}`
	if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "oauth_config.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	cfg, err := Load(link)
	if err != nil {
		t.Fatal(err)
	}
	resolvedTarget, _ := filepath.EvalSymlinks(target)
	if cfg.ConfigPath() != resolvedTarget {
		t.Fatalf("ConfigPath = %q, want resolved target %q", cfg.ConfigPath(), resolvedTarget)
	}
	s := cfg.SettingsSnapshot()
	s.RootFolderID = "root-b"
	if err := cfg.ApplySettings(s); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("config link replaced by regular file: %v %v", info, err)
	}
	data, err := os.ReadFile(target)
	if err != nil || !strings.Contains(string(data), "root-b") {
		t.Fatalf("target not updated through link: %v %s", err, data)
	}
}

// Formatting-only external rewrite: writes (incl. TOTP counter
// persist) proceed; semantic change refuses with recovery guidance
// and fails the export/import fingerprint preflight.
func TestFormattingOnlyExternalChangeRecovery(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t-token-0123456789abcdef01234567","root_folder_id":"root-a"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if err := cfg.SetTOTPSecretWithCounter(secret, 100); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Reformat: compact + key order shuffled by hand (same JSON value).
	reformatted := strings.ReplaceAll(strings.TrimSpace(string(data)), "\n", "")
	reformatted = strings.ReplaceAll(reformatted, "  ", "")
	if reformatted == string(data) {
		reformatted = string(data) + "\n\n"
	}
	if err := os.WriteFile(path, []byte(reformatted), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.VerifyConfigFileUnchanged(); err != nil {
		t.Fatalf("formatting-only change failed preflight: %v", err)
	}
	if !cfg.ConsumeTOTPCounter(101, TOTPSecretHash(secret)) {
		t.Fatal("TOTP counter persist blocked by formatting-only change")
	}
	// Semantic change: refused everywhere.
	data, _ = os.ReadFile(path)
	semantic := strings.Replace(string(data), "root-a", "root-evil", 1)
	if err := os.WriteFile(path, []byte(semantic), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.VerifyConfigFileUnchanged(); err == nil ||
		!strings.Contains(err.Error(), "restart the server") {
		t.Fatalf("semantic change preflight = %v, want recovery error", err)
	}
	if cfg.ConsumeTOTPCounter(102, TOTPSecretHash(secret)) {
		t.Fatal("TOTP counter consumed over semantic external change")
	}
	s := cfg.SettingsSnapshot()
	s.RootFolderID = "root-b"
	if err := cfg.ApplySettings(s); err == nil {
		t.Fatal("settings persist overwrote semantic external change")
	}
}

// Bcrypt cost outside 4-16 (or malformed) warns at load.
func TestBcryptCostWarnsAtLoad(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t-token-0123456789abcdef01234567","root_folder_id":"root-a","admin_password_hash":"$2a$31$abcdefghijklmnopqrstuuVZp6FqJ0J0J0J0J0J0J0J0J0J0J0J0J"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range cfg.Warnings() {
		if strings.Contains(w, "bcrypt cost 31") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no bcrypt cost warning in %v", cfg.Warnings())
	}
	if !cfg.CompleteForReadOnly() {
		t.Fatal("complete config not CompleteForReadOnly")
	}
}

// ConsumeTOTPCounter is bound to the verified secret's hash.
func TestConsumeTOTPCounterBoundToSecretHash(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t-token-0123456789abcdef01234567","root_folder_id":"root-a"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if err := cfg.SetTOTPSecretWithCounter(secret, 100); err != nil {
		t.Fatal(err)
	}
	if cfg.ConsumeTOTPCounter(101, TOTPSecretHash("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")) {
		t.Fatal("counter consumed against a different secret")
	}
	if cfg.ConsumeTOTPCounter(101, "") {
		t.Fatal("counter consumed with empty expected hash")
	}
	if !cfg.ConsumeTOTPCounter(101, TOTPSecretHash(secret)) {
		t.Fatal("counter rejected for the verified secret")
	}
}

// Instance lock: canonical (symlink + case-folded base) and the
// shared credentials-dir guard; unavailable vs held are distinct.
func TestInstanceLockCanonicalAndCredentials(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "oauth_config.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := AcquireInstanceLock(target)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	// Case-variant spelling maps to the same lock file.
	if _, err := AcquireInstanceLock(filepath.Join(dir, "OAUTH_CONFIG.JSON")); !errors.Is(err, ErrInstanceLocked) {
		t.Fatalf("case-variant lock = %v, want ErrInstanceLocked", err)
	}
	// Symlink spelling too.
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err == nil {
		if _, err := AcquireInstanceLock(link); !errors.Is(err, ErrInstanceLocked) {
			t.Fatalf("symlink lock = %v, want ErrInstanceLocked", err)
		}
	}
	// Credentials dir guard.
	credDir := filepath.Join(dir, "credentials")
	credLock, err := AcquireCredentialsLock(credDir)
	if err != nil {
		t.Fatal(err)
	}
	defer credLock.Release()
	if _, err := AcquireCredentialsLock(credDir); !errors.Is(err, ErrInstanceLocked) {
		t.Fatalf("second credentials lock = %v, want ErrInstanceLocked", err)
	}
	// Missing parent dir: fatal, NOT warn-continue unavailable
	// (round 4: unavailable is only absent lock + read-only dir).
	if _, err := AcquireInstanceLock(filepath.Join(dir, "nope", "oauth_config.json")); err == nil ||
		errors.Is(err, ErrInstanceLockUnavailable) || errors.Is(err, ErrInstanceLocked) {
		t.Fatalf("missing-dir lock = %v, want a fatal non-unavailable error", err)
	}
}
