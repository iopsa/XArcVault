package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xarchive/internal/app/crypto"
	"xarchive/internal/app/drive"
)

func TestBackupExportImportRoundTrip(t *testing.T) {
	cfg := testConfig(t)
	pool := drive.NewPool(cfg)
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	aead, err := crypto.NewSecretAEAD(cfg.TokenKey())
	if err != nil {
		t.Fatal(err)
	}
	encRefresh, err := crypto.EncryptSecret(aead, "refresh-token-value")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokensPath,
		[]byte(`{"a@example.com":{"refresh_token":"`+encRefresh+`","scopes":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/backup", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("export: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "xarchive-backup-") {
		t.Fatalf("export filename missing: %q", cd)
	}
	var backup backupFile
	if err := json.Unmarshal(rec.Body.Bytes(), &backup); err != nil {
		t.Fatalf("export body: %v", err)
	}
	if backup.Version != 1 || len(backup.Tokens) != 1 {
		t.Fatalf("unexpected backup: version=%d tokens=%d", backup.Version, len(backup.Tokens))
	}
	if _, ok := backup.Config["secret_key"]; !ok {
		t.Fatal("backup config missing secret_key")
	}

	// Wipe the token store, then restore from the export.
	if err := os.Remove(tokensPath); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/admin/backup", strings.NewReader(rec.Body.String()))
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("import: got %d (%s)", rec.Code, rec.Body.String())
	}
	data, err := os.ReadFile(tokensPath)
	if err != nil || !strings.Contains(string(data), "a@example.com") {
		t.Fatalf("token store not restored: %v %s", err, data)
	}
	if _, err := os.Stat(cfg.ConfigPath() + ".bak"); err != nil {
		t.Fatalf("config .bak not kept: %v", err)
	}
}

func TestBackupImportRejectsBadShape(t *testing.T) {
	cfg := testConfig(t)
	pool := drive.NewPool(cfg)
	for name, body := range map[string]string{
		"not json":      "{nope",
		"wrong version": `{"version":2,"config":{"secret_key":"x"},"tokens":{}}`,
		"no keys":       `{"version":1,"config":{},"tokens":{}}`,
		"bad token":     `{"version":1,"config":{"secret_key":"x","admin_password_hash":"h"},"tokens":{"a@example.com":42}}`,
		"empty secret":  `{"version":1,"config":{"secret_key":"","admin_password_hash":"h"},"tokens":{}}`,
		"no password":   `{"version":1,"config":{"secret_key":"x"},"tokens":{}}`,
		"empty record":  `{"version":1,"config":{"secret_key":"x","admin_password_hash":"h"},"tokens":{"a@example.com":{}}}`,
		"undecryptable": `{"version":1,"config":{"secret_key":"x","admin_password_hash":"h"},"tokens":{"a@example.com":{"refresh_token":"enc:v1:xyz"}}}`,
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/admin/backup", strings.NewReader(body))
		ImportBackup(cfg, pool).ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", name, rec.Code)
		}
	}
}

func TestTOTPEnableDisableFlow(t *testing.T) {
	cfg := testConfig(t)

	rec := httptest.NewRecorder()
	TOTPSetup(cfg).ServeHTTP(rec, httptest.NewRequest("POST", "/api/admin/totp/setup", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("setup: got %d (%s)", rec.Code, rec.Body.String())
	}
	var setup struct {
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauth_uri"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &setup); err != nil || setup.Secret == "" {
		t.Fatalf("setup body: %v %s", err, rec.Body.String())
	}
	if !strings.HasPrefix(setup.OTPAuthURI, "otpauth://totp/") {
		t.Fatalf("bad otpauth uri: %s", setup.OTPAuthURI)
	}
	if cfg.TOTPSecret() != "" {
		t.Fatal("setup stored the secret before verification")
	}

	code, err := crypto.TOTPCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	body := `{"secret":"` + setup.Secret + `","code":"` + code + `"}`
	req := httptest.NewRequest("POST", "/api/admin/totp/enable", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	TOTPEnable(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.TOTPSecret() != setup.Secret {
		t.Fatal("secret not stored after enable")
	}
	// Stored form must be encrypted, never plaintext.
	raw, err := os.ReadFile(cfg.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), setup.Secret) {
		t.Fatal("TOTP secret stored in plaintext")
	}
	if !strings.Contains(string(raw), "enc:v1:") {
		t.Fatal("TOTP secret not encrypted at rest")
	}

	// The enrollment code cannot be replayed to disable.
	req = httptest.NewRequest("POST", "/api/admin/totp/disable",
		strings.NewReader(`{"code":"`+code+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	TOTPDisable(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("disable with replayed enrollment code: got %d, want 400", rec.Code)
	}
	// Disable with the next step's code (inside the drift window, fresh counter).
	code, _ = crypto.TOTPCode(setup.Secret, time.Now().Add(30*time.Second))
	req = httptest.NewRequest("POST", "/api/admin/totp/disable",
		strings.NewReader(`{"code":"`+code+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	TOTPDisable(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.TOTPSecret() != "" {
		t.Fatal("secret still set after disable")
	}
}

// A backup that passes shape checks but would fail config load (corrupt
// session_version) must be rejected with live files untouched; a valid
// import must bump the session version so old JWTs stay dead.
func TestBackupImportRollbackAndSessionBump(t *testing.T) {
	cfg := testConfig(t)
	pool := drive.NewPool(cfg)
	before, err := os.ReadFile(cfg.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	bad := `{"version":1,"config":{"secret_key":"new-secret","token_encryption_key":"new-token","admin_password_hash":"h","session_version":"corrupt"},"tokens":{}}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/admin/backup", strings.NewReader(bad))
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("corrupt session_version backup: got %d (%s), want 400", rec.Code, rec.Body.String())
	}
	after, err := os.ReadFile(cfg.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("live config changed by rejected backup")
	}
	if cfg.SecretKey() != "test-secret" {
		t.Fatalf("in-memory secret changed by rejected backup: %q", cfg.SecretKey())
	}

	good := `{"version":1,"config":{"secret_key":"restored-secret","token_encryption_key":"restored-token","admin_username":"admin","admin_password_hash":"h","session_version":0},"tokens":{}}`
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/admin/backup", strings.NewReader(good))
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid import: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.SecretKey() != "restored-secret" {
		t.Fatalf("secret not restored: %q", cfg.SecretKey())
	}
	if cfg.SessionVersion() != 1 {
		t.Fatalf("session version after import = %d, want 1 (bumped past backup's 0)", cfg.SessionVersion())
	}
}

func TestTOTPEnableRejectsWeakSecret(t *testing.T) {
	cfg := testConfig(t)
	weak := "GEZDG===" // "123" — 3 bytes
	code, err := crypto.TOTPCode(weak, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	body := `{"secret":"` + weak + `","code":"` + code + `"}`
	req := httptest.NewRequest("POST", "/api/admin/totp/enable", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	TOTPEnable(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("weak secret enable: got %d, want 400", rec.Code)
	}
	if cfg.TOTPSecret() != "" {
		t.Fatal("weak secret was stored")
	}
}
