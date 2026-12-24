package handlers

import (
	"encoding/base32"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
	"drivestash/internal/app/middleware"
)

func BenchmarkAuditLogEntry(b *testing.B) {
	dir := b.TempDir()
	b.Setenv("BASE_DIR", dir)
	b.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	path := filepath.Join(dir, "oauth_config.json")
	content := `{"secret_key":"353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a","token_encryption_key":"368301c2b7276bc34a983b3db7737af6cf03bb8826bd6365ef02143560e51f91","root_folder_id":"abc","admin_username":"admin","admin_password_hash":"$2a$10$abcdefghijklmnopqrstuuVZp6FqJ0J0J0J0J0J0J0J0J0J0J0J0J0"}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		b.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		b.Fatal(err)
	}
	auditLog(cfg, "warmup", "admin")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		auditLog(cfg, "login", "admin")
	}
}

// Round 13 M3: enabling admin_domain_only without APP_DOMAIN is
// a 400 before step-up (no proof supplied here, and the answer
// is not step_up_required); with APP_DOMAIN set the flip goes
// through the normal step-up path.
func TestSettingsDomainOnlyRequiresAppDomain(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if cfg.AppDomainSet() {
		t.Skip("APP_DOMAIN set in test environment")
	}
	pool := drive.NewPool(cfg)
	body := settingsPayload(cfg, map[string]string{"admin_domain_only": "true"})
	if rec := postSettings(cfg, pool, body, "", ""); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "APP_DOMAIN") {
		t.Fatalf("domain-only flip without APP_DOMAIN: got %d (%s), want 400 naming APP_DOMAIN", rec.Code, rec.Body.String())
	}
	if cfg.AdminDomainOnly() {
		t.Fatal("domain-only applied despite rejection")
	}

	t.Setenv("APP_DOMAIN", "panel.mydomain.dev")
	cfg2 := strongTestConfig(t)
	if !cfg2.AppDomainSet() {
		t.Fatal("APP_DOMAIN not picked up by config load")
	}
	body = settingsPayload(cfg2, map[string]string{"admin_domain_only": "true"})
	if rec := postSettings(cfg2, drive.NewPool(cfg2), body, "", ""); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("domain-only flip with APP_DOMAIN, no step-up: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}
	if rec := postSettings(cfg2, drive.NewPool(cfg2), body, testAdminPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("domain-only flip with APP_DOMAIN + step-up: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if !cfg2.AdminDomainOnly() {
		t.Fatal("domain-only not applied")
	}
}

// Round 13: a loopback session cannot complete the OAuth
// callback, nor clear the audit log, once admin_domain_only
// is on (session recheck includes the domain flip).
func TestDomainOnlyBlocksCallbackAndClearAudit(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfigWithExtraKeys(t, `,"admin_domain_only":true`)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	mkReq := func(method, target string) *http.Request {
		req := httptest.NewRequest(method, target, nil)
		req.Host = "localhost"
		req.AddCookie(&http.Cookie{Name: middleware.SessionCookieNameFor(false), Value: token})
		return req
	}
	rec := httptest.NewRecorder()
	OAuthCallback(cfg, drive.NewPool(cfg)).ServeHTTP(rec, mkReq("GET", "/api/auth/google/callback?code=x&state=y"))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Access denied") {
		t.Fatalf("callback on loopback with domain-only: got %d (%s), want 403", rec.Code, rec.Body.String())
	}

	auditLog(cfg, "login", "admin")
	rec = httptest.NewRecorder()
	ClearAuditTrail(cfg).ServeHTTP(rec, mkReq("POST", "/api/admin/audit/clear"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("clear audit on loopback with domain-only: got %d (%s), want 403", rec.Code, rec.Body.String())
	}
	raw, err := os.ReadFile(auditPath(cfg))
	if err != nil || !strings.Contains(string(raw), `"event":"login"`) {
		t.Fatalf("audit trail cleared despite domain gate: err=%v raw=%s", err, raw)
	}
}

// Round 13: client-supplied TOTP secrets are capped at 64
// decoded bytes, rejected before step-up.
func TestTOTPEnableRejectsOversizedSecret(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	secret := base32.StdEncoding.EncodeToString(make([]byte, 65))
	body := `{"secret":"` + secret + `","code":"000000"}`
	req := httptest.NewRequest("POST", "/api/admin/totp/enable", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	TOTPEnable(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized TOTP secret: got %d (%s), want 400", rec.Code, rec.Body.String())
	}
	if cfg.TOTPSecret() != "" {
		t.Fatal("oversized secret stored")
	}
}

// Round 13 audit: mode is re-tightened on every entry, and an
// externally replaced audit.log receives subsequent entries
// (cached descriptor identity check).
func TestAuditModeRetightenedAndReplaceDetected(t *testing.T) {
	cfg := testConfig(t)
	auditLog(cfg, "login", "admin")
	if err := os.Chmod(auditPath(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	auditLog(cfg, "logout", "admin")
	info, err := os.Stat(auditPath(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("audit.log mode %o not re-tightened to 0600", info.Mode().Perm())
	}
	// External replace: new inode with a marker line.
	if err := os.Remove(auditPath(cfg)); err != nil {
		t.Fatal(err)
	}
	marker := "{\"time\":\"2026-12-19T00:00:00Z\",\"event\":\"marker\"}\n"
	if err := os.WriteFile(auditPath(cfg), []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	auditLog(cfg, "settings_updated", "admin")
	raw, err := os.ReadFile(auditPath(cfg))
	if err != nil || !strings.Contains(string(raw), `"event":"marker"`) ||
		!strings.Contains(string(raw), `"event":"settings_updated"`) {
		t.Fatalf("entry after external replace lost: err=%v raw=%s", err, raw)
	}
}
