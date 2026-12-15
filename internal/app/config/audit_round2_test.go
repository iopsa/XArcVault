package config

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// ConsumeTOTPCounter takes writeMu like every other mutator; the
// Locked variant is the one backup/step-up handlers use while
// already holding LockWrites.
func TestConsumeTOTPCounterWriteLock(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t-token-0123456789abcdef01234567","root_folder_id":"root-a"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.EnableTOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 100); err != nil {
		t.Fatal(err)
	}
	unlock := cfg.LockWrites()
	// Locked variant works under the held lock (no deadlock).
	if !cfg.ConsumeTOTPCounterLocked(101, TOTPSecretHash("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")) {
		t.Fatal("ConsumeTOTPCounterLocked under LockWrites failed")
	}
	// Public variant blocks until the write lock is released.
	done := make(chan bool, 1)
	go func() { done <- cfg.ConsumeTOTPCounter(102, TOTPSecretHash("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")) }()
	select {
	case <-done:
		t.Fatal("ConsumeTOTPCounter ran while LockWrites was held")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("ConsumeTOTPCounter after unlock failed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ConsumeTOTPCounter never completed after unlock")
	}
}

// SettingsSnapshotWithVersion / AuthSnapshot describe one moment.
func TestSnapshotsConsistent(t *testing.T) {
	t.Setenv("ADMIN_DOMAIN_ONLY", "enabled")
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t-token-0123456789abcdef01234567","root_folder_id":"root-a","admin_username":"admin","session_version":7}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s, version, totpEnabled, envLocked := cfg.SettingsSnapshotWithVersion()
	if version == "" || version != cfg.SettingsVersion() {
		t.Fatalf("snapshot version %q != SettingsVersion %q", version, cfg.SettingsVersion())
	}
	if s.RootFolderID != "root-a" || totpEnabled {
		t.Fatalf("snapshot = %+v totp=%v", s, totpEnabled)
	}
	found := false
	for _, k := range envLocked {
		if k == "admin_domain_only" {
			found = true
		}
	}
	if !found {
		t.Fatalf("envLocked = %v, want admin_domain_only", envLocked)
	}
	snap := cfg.AuthSnapshot()
	if snap.AdminUsername != "admin" || snap.SessionVersion != 7 || !snap.AdminDomainOnly || snap.SecretKey == "" {
		t.Fatalf("auth snapshot = %+v", snap)
	}
}

// Env overrides re-apply from load-captured parsed values:
// ADMIN_DOMAIN_ONLY=enabled and a whitespace-padded cap keep their
// load-time meaning after a settings save, even if the process env
// changes afterwards.
func TestEnvReapplyUsesCapturedValues(t *testing.T) {
	t.Setenv("ADMIN_DOMAIN_ONLY", "enabled")
	t.Setenv("ACCOUNT_STORAGE_CAP_BYTES", " 12345 ")
	t.Setenv("BACKEND_URL", "https://api.example.com")
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t-token-0123456789abcdef01234567","root_folder_id":"root-a","admin_domain_only":false,"account_storage_cap_bytes":999}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AdminDomainOnly() {
		t.Fatal("ADMIN_DOMAIN_ONLY=enabled did not enable at load")
	}
	if cfg.AccountStorageCapBytes() != 12345 {
		t.Fatalf("cap = %d, want 12345 (trimmed)", cfg.AccountStorageCapBytes())
	}
	// Change the process env after load; re-apply must not notice.
	t.Setenv("ADMIN_DOMAIN_ONLY", "disabled")
	t.Setenv("ACCOUNT_STORAGE_CAP_BYTES", "777")
	t.Setenv("BACKEND_URL", "https://other.example.com")
	next := cfg.SettingsSnapshot()
	next.AdminDomainOnly = false
	next.AccountStorageCapBytes = 555
	next.BackendURL = "https://panel.example.com"
	if err := cfg.ApplySettings(next); err != nil {
		t.Fatal(err)
	}
	applied := cfg.SettingsSnapshot()
	if !applied.AdminDomainOnly {
		t.Fatal("env admin_domain_only lost on settings re-apply (enabled spelling)")
	}
	if applied.AccountStorageCapBytes != 12345 {
		t.Fatalf("cap after save = %d, want captured 12345", applied.AccountStorageCapBytes)
	}
	if applied.BackendURL != "https://api.example.com" {
		t.Fatalf("backend after save = %q, want captured env value", applied.BackendURL)
	}
}

// PORT/BIND_ADDR/APP_DOMAIN canonicalize once through the shared
// validator.
func TestCanonicalNetworkEnv(t *testing.T) {
	t.Setenv("PORT", " 03098 ")
	t.Setenv("BIND_ADDR", " [::1] ")
	t.Setenv("APP_DOMAIN", "https://Example.COM:8443/")
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t-token-0123456789abcdef01234567","root_folder_id":"root-a"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port() != "3098" || cfg.BindAddr() != "::1" || cfg.AppDomain() != "example.com" || cfg.APIHost() != "api.example.com" {
		t.Fatalf("canonical = port %q bind %q domain %q api %q", cfg.Port(), cfg.BindAddr(), cfg.AppDomain(), cfg.APIHost())
	}
	for name, env := range map[string]map[string]string{
		"port zero":        {"PORT": "0"},
		"port junk":        {"PORT": "30x98"},
		"bind url":         {"BIND_ADDR": "https://localhost"},
		"bind with port":   {"BIND_ADDR": "localhost:3098"},
		"domain under":     {"APP_DOMAIN": "foo_bar.com"},
		"domain empty lbl": {"APP_DOMAIN": "a..b.com"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("PORT", "")
			t.Setenv("BIND_ADDR", "")
			t.Setenv("APP_DOMAIN", "")
			for k, v := range env {
				t.Setenv(k, v)
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("Load with %v succeeded, want validation error", env)
			}
		})
	}
	// Hostname bind canonicalizes case/trailing dot.
	t.Setenv("PORT", "")
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("BIND_ADDR", " LocalHost. ")
	cfg, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BindAddr() != "localhost" {
		t.Fatalf("bind = %q, want localhost", cfg.BindAddr())
	}
}

// Advisory instance lock: second acquire fails with the
// stop-the-server-first message; release frees it.
func TestInstanceLock(t *testing.T) {
	path := writeConfig(t, `{}`)
	first, err := AcquireInstanceLock(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireInstanceLock(path); !errors.Is(err, ErrInstanceLocked) ||
		!strings.Contains(err.Error(), "stop the server first") {
		t.Fatalf("second acquire err = %v, want ErrInstanceLocked/stop the server first", err)
	}
	first.Release()
	second, err := AcquireInstanceLock(path)
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	second.Release()
}

// External config changes are detected at persist time instead of
// being silently overwritten; a deliberate reload adopts them.
func TestPersistDetectsExternalChange(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t-token-0123456789abcdef01234567","root_folder_id":"root-a"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a manual edit / another tool while the server runs.
	if err := os.WriteFile(path, []byte(`{"secret_key":"k-secret-0123456789abcdef0123456","token_encryption_key":"t-token-0123456789abcdef01234567","root_folder_id":"root-external"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	next := cfg.SettingsSnapshot()
	next.RootFolderID = "root-panel"
	if err := cfg.ApplySettings(next); err == nil || !strings.Contains(err.Error(), "changed on disk") {
		t.Fatalf("ApplySettings over external change err = %v, want changed-on-disk refusal", err)
	}
	// The external value is still on disk, untouched.
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "root-external") {
		t.Fatalf("external change was overwritten: %s", data)
	}
	// Reload adopts it; writes work again afterwards.
	if err := cfg.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	if cfg.RootFolderID() != "root-external" {
		t.Fatalf("root after reload = %q", cfg.RootFolderID())
	}
	next = cfg.SettingsSnapshot()
	next.RootFolderID = "root-panel"
	if err := cfg.ApplySettings(next); err != nil {
		t.Fatalf("ApplySettings after reload: %v", err)
	}
	// Deletion is detected too.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplySettings(next); err == nil || !strings.Contains(err.Error(), "removed on disk") {
		t.Fatalf("ApplySettings after external delete err = %v, want removed-on-disk refusal", err)
	}
}
