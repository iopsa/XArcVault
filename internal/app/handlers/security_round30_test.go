package handlers

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
	"drivestash/internal/app/middleware"
)

// Forced default-password change: gate blocks API routes except
// me/settings; settings save must set a non-default password and
// nothing else; a successful change clears the persisted flag.
func TestMustChangePasswordGateAndSettings(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := cfg.MarkMustChangePassword(); err != nil {
		t.Fatal(err)
	}
	gate := MustChangePasswordGate(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/api/files", http.StatusForbidden},
		{"GET", "/api/auth/me", http.StatusOK},
		{"GET", "/api/admin/settings", http.StatusOK},
		{"POST", "/api/admin/settings", http.StatusOK},
		{"DELETE", "/api/admin/audit", http.StatusForbidden},
	} {
		rec := httptest.NewRecorder()
		gate.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Errorf("%s %s: got %d (%s), want %d", tc.method, tc.path, rec.Code, rec.Body.String(), tc.want)
		}
		if tc.want == http.StatusForbidden && !strings.Contains(rec.Body.String(), "must_change_password") {
			t.Errorf("%s %s: body lacks must_change_password code: %s", tc.method, tc.path, rec.Body.String())
		}
	}
	// Save without a new password is refused.
	body := settingsPayload(cfg, nil)
	if rec := postSettings(cfg, pool, body, testAdminPassword, ""); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "must_change_password") {
		t.Fatalf("settings save without password change: got %d (%s)", rec.Code, rec.Body.String())
	}
	// Save changing other fields alongside: the other fields are
	// pinned to their stored values (a fresh install form submits
	// an empty root folder), only the password changes.
	rootBefore := cfg.RootFolderID()
	body = settingsPayload(cfg, map[string]string{
		"admin_password": "brand-new-password-1", "root_folder_id": "otherroot",
	})
	if rec := postSettings(cfg, pool, body, testAdminPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("settings save with extra change: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.RootFolderID() != rootBefore {
		t.Fatalf("root folder changed during forced password change: %q -> %q", rootBefore, cfg.RootFolderID())
	}
	if cfg.MustChangePassword() {
		t.Fatal("must_change_password still set after password change")
	}
}

// Clear log needs login + panel confirm only (user decision
// 2026-12-19: no step-up password/TOTP, even with TOTP enabled);
// unauthenticated requests still get 401 from the route auth, and
// audit_cleared is the fresh log's first entry.
func TestClearAuditTrailNoStepUpAndEntry(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	_ = enableTOTPForTest(t, cfg)
	auditLog(cfg, "login", "admin")
	// Unauthenticated: the route auth wrapper rejects before the
	// handler runs, and the log is untouched.
	rec := httptest.NewRecorder()
	middleware.RequireAuth(cfg)(ClearAuditTrail(cfg)).ServeHTTP(rec,
		httptest.NewRequest("DELETE", "/api/admin/audit", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("clear unauthenticated: got %d (%s), want 401", rec.Code, rec.Body.String())
	}
	// Authenticated handler with no step-up proof at all succeeds.
	rec = httptest.NewRecorder()
	ClearAuditTrail(cfg).ServeHTTP(rec, httptest.NewRequest("DELETE", "/api/admin/audit", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("clear without step-up: got %d (%s)", rec.Code, rec.Body.String())
	}
	raw, err := os.ReadFile(filepath.Join(cfg.CredentialsDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "audit_cleared") || strings.Contains(string(raw), `"event":"login"`) {
		t.Fatalf("fresh audit log wrong: %s", raw)
	}
}

// Partial clear (round 11 L1): if one generation cannot be
// removed, the handler still records audit_cleared (marked
// partial) instead of erasing the trail silently, and answers 500.
func TestClearAuditTrailPartialFailureStillRecords(t *testing.T) {
	cfg := strongTestConfig(t)
	auditLog(cfg, "login", "admin")
	// audit.log.1 as a non-empty directory cannot be os.Remove'd.
	rotated := filepath.Join(cfg.CredentialsDir(), "audit.log.1")
	if err := os.MkdirAll(rotated, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rotated, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ClearAuditTrail(cfg).ServeHTTP(rec, httptest.NewRequest("DELETE", "/api/admin/audit", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("partial clear: got %d (%s), want 500", rec.Code, rec.Body.String())
	}
	raw, err := os.ReadFile(filepath.Join(cfg.CredentialsDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "audit_cleared") || !strings.Contains(string(raw), "partial") {
		t.Fatalf("partial clear left no audit_cleared record: %s", raw)
	}
	if strings.Contains(string(raw), `"event":"login"`) {
		t.Fatalf("main log was not cleared: %s", raw)
	}
}

// Revoke-sessions requires both factors when TOTP is enabled.
func TestRevokeSessionsRequiresBothFactors(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	secret := enableTOTPForTest(t, cfg)
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/auth/revoke-sessions", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		RevokeSessions(cfg).ServeHTTP(rec, req)
		return rec
	}
	if rec := post(`{"step_up_password":"` + testAdminPassword + `"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("revoke with password only: got %d (%s)", rec.Code, rec.Body.String())
	}
	code, err := crypto.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if rec := post(`{"step_up_password":"` + testAdminPassword + `","step_up_totp":"` + code + `"}`); rec.Code != http.StatusOK {
		t.Fatalf("revoke with both: got %d (%s)", rec.Code, rec.Body.String())
	}
}

// An IP with a recent successful login is exempt from the global
// failure budget; other IPs stay locked out.
func TestGlobalBudgetSuccessIPExempt(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	for i := 0; i < globalAuthMaxFailures; i++ {
		if _, ok := globalAuthBudget.reserve("198.51.100.99"); !ok {
			t.Fatalf("budget exhausted early at %d", i)
		}
	}
	login := func(remote string) int {
		req := httptest.NewRequest("POST", "/api/auth/login",
			strings.NewReader(`{"password":"`+testAdminPassword+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		Login(cfg).ServeHTTP(rec, req)
		return rec.Code
	}
	if code := login("203.0.113.7:1234"); code != http.StatusTooManyRequests {
		t.Fatalf("unknown IP over budget: got %d, want 429", code)
	}
	recordAuthSuccessIP("192.0.2.1")
	if code := login("192.0.2.1:1234"); code != http.StatusOK {
		t.Fatalf("recent-success IP over budget: got %d, want 200", code)
	}
}

// Logout revokes both the Bearer and the cookie token.
func TestLogoutRevokesBearerAndCookie(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	snap := cfg.AuthSnapshot()
	bearer, err := crypto.SignAdmin(snap.SecretKey, time.Hour, snap.SessionVersion)
	if err != nil {
		t.Fatal(err)
	}
	cookieTok, err := crypto.SignAdmin(snap.SecretKey, time.Hour, snap.SessionVersion)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/auth/logout", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.AddCookie(&http.Cookie{Name: middleware.SessionCookieNameFor(false), Value: cookieTok})
	rec := httptest.NewRecorder()
	Logout(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout: got %d (%s)", rec.Code, rec.Body.String())
	}
	for name, tok := range map[string]string{"bearer": bearer, "cookie": cookieTok} {
		claims, err := crypto.Verify(snap.SecretKey, tok)
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.IsTokenRevoked(claims.JTI) {
			t.Errorf("%s token not revoked after logout", name)
		}
	}
}
