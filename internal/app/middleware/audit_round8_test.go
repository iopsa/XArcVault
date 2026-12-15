package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Round 8 #5 (CORS half): the panel now sends step-up proof for
// bodyless actions in X-Step-Up-Password-B64, so a split
// panel/auth-host deployment's preflight must allow that header
// (alongside the legacy raw header API clients may still use), or
// the browser blocks the retry before it is sent.
func TestCORSPreflightAllowsStepUpB64Header(t *testing.T) {
	t.Setenv("APP_DOMAIN", "https://Example.com/")
	t.Setenv("PORT", "3098")
	cfg := testConfig(t)
	handler := New(cfg).Wrap(okHandler())

	req := httptest.NewRequest("OPTIONS", "/api/admin/backup", nil)
	req.Host = "api.example.com"
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Origin", "https://example.com")
	req.Header.Set("Access-Control-Request-Method", "GET")
	req.Header.Set("Access-Control-Request-Headers", "X-Step-Up-Password-B64")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight: got %d, want 204", rec.Code)
	}
	allow := rec.Header().Get("Access-Control-Allow-Headers")
	for _, want := range []string{
		"X-Step-Up-Password-B64", "X-Step-Up-Password", "X-Step-Up-Totp",
	} {
		if !strings.Contains(allow, want) {
			t.Errorf("Access-Control-Allow-Headers = %q, want it to include %s", allow, want)
		}
	}
}
