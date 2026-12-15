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
	if err := os.WriteFile(tokensPath,
		[]byte(`{"a@example.com":{"refresh_token":"enc:v1:xyz","scopes":[]}}`), 0o600); err != nil {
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
		"bad token":     `{"version":1,"config":{"secret_key":"x"},"tokens":{"a@example.com":42}}`,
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

	// Disable with a valid code.
	code, _ = crypto.TOTPCode(setup.Secret, time.Now())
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
