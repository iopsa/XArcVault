package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"drivestash/internal/app/drive"
)

// Login is password-only: a missing or wrong username field (older
// API clients) must not fail a correct password, and a wrong
// password still fails.
func TestLoginPasswordOnly(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	for name, body := range map[string]string{
		"no username":    `{"password":"` + testAdminPassword + `"}`,
		"wrong username": `{"username":"not-the-admin","password":"` + testAdminPassword + `"}`,
		"empty username": `{"username":"","password":"` + testAdminPassword + `"}`,
	} {
		req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		Login(cfg).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "access_token") ||
			!strings.Contains(rec.Body.String(), `"ok":true`) {
			t.Fatalf("%s: got %d (%s), want 200 ok without access_token", name, rec.Code, rec.Body.String())
		}
		if len(rec.Result().Cookies()) == 0 {
			t.Fatalf("%s: no session cookie set", name)
		}
	}
	req := httptest.NewRequest("POST", "/api/auth/login",
		strings.NewReader(`{"password":"wrong-password"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	Login(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong password: got %d (%s), want 400", rec.Code, rec.Body.String())
	}
}

// A settings save that only changes admin_username is a no-change
// save: no step-up demanded, stored value untouched.
func TestSettingsUsernameIgnored(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	before := cfg.AdminUsername()
	body := settingsPayload(cfg, map[string]string{"admin_username": "someone-else"})
	rec := postSettings(cfg, pool, body, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("username-only settings save: got %d (%s), want 200 without step-up", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "admin_username") &&
		strings.Contains(rec.Body.String(), `"changed_fields":["admin_username"]`) {
		t.Fatalf("admin_username reported as changed: %s", rec.Body.String())
	}
	if cfg.AdminUsername() != before {
		t.Fatalf("stored admin_username changed to %q, want %q", cfg.AdminUsername(), before)
	}
}
