package middleware

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// H1: CF-Connecting-IP is ignored (and stripped) by default —
// a generic loopback proxy forwards a client-supplied value
// verbatim, so it must not mint rate-limit identities. Only
// TRUST_CF_CONNECTING_IP=1 (Cloudflare Tunnel) enables it.
func TestCFConnectingIPIgnoredByDefault(t *testing.T) {
	SetTrustCFConnectingIP(false)
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("CF-Connecting-IP", "198.51.100.7")
	req.Header.Set("X-Forwarded-For", "203.0.113.2")
	if got := ClientIP(req); got != "203.0.113.2" {
		t.Errorf("default: ClientIP = %q, want XFF rightmost 203.0.113.2", got)
	}
	// Stripped even from a loopback peer while trust is off;
	// XFF survives.
	var seen http.Header
	handler := (&M{}).stripUntrustedForwarded(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
	}))
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if got := seen.Get("CF-Connecting-IP"); got != "" {
		t.Errorf("default: CF-Connecting-IP = %q downstream, want stripped", got)
	}
	if got := seen.Get("X-Forwarded-For"); got == "" {
		t.Error("default: X-Forwarded-For stripped from loopback peer, want kept")
	}
	// Enabled (Cloudflare Tunnel): CF wins again.
	SetTrustCFConnectingIP(true)
	defer SetTrustCFConnectingIP(false)
	req2 := httptest.NewRequest("GET", "/", nil)
	req2.RemoteAddr = "127.0.0.1:5555"
	req2.Header.Set("CF-Connecting-IP", "198.51.100.7")
	req2.Header.Set("X-Forwarded-For", "203.0.113.2")
	if got := ClientIP(req2); got != "198.51.100.7" {
		t.Errorf("trusted: ClientIP = %q, want CF 198.51.100.7", got)
	}
}

// H1 wiring: New(cfg) sets the per-router gate from TRUST_CF_CONNECTING_IP.
func TestNewWiresCFTrustFromEnv(t *testing.T) {
	defer SetTrustCFConnectingIP(false)
	t.Setenv("TRUST_CF_CONNECTING_IP", "1")
	if m := New(testConfig(t)); !m.trustCF {
		t.Error("TRUST_CF_CONNECTING_IP=1: router trust off after New, want on")
	}
	t.Setenv("TRUST_CF_CONNECTING_IP", "")
	if m := New(testConfig(t)); m.trustCF {
		t.Error("TRUST_CF_CONNECTING_IP unset: router trust on after New, want off")
	}
}

// M1: POST /api/auth/login is exempt from the rejection guard's
// 429 (its own failure limiter still applies downstream), so a
// noisy CGNAT neighbour cannot lock the admin's login submit.
func TestRejectionGuardExemptsLoginPost(t *testing.T) {
	if !guardExempt(httptest.NewRequest("POST", "/api/auth/login", nil)) {
		t.Error("POST /api/auth/login not guard-exempt")
	}
	if guardExempt(httptest.NewRequest("GET", "/api/auth/login", nil)) {
		t.Error("GET /api/auth/login guard-exempt, want only POST")
	}
	if guardExempt(httptest.NewRequest("POST", "/api/admin/settings", nil)) {
		t.Error("POST /api/admin/settings guard-exempt, want not")
	}
	// Static assets are exempt like the shell: the lazy
	// passphrase checker must not 429 behind a burned
	// rejection bucket either (fail-safe consistency with
	// the flood limiter's exemption list, not a bypass --
	// it is a public static GET).
	if !guardExempt(httptest.NewRequest("GET", "/passphrase-check.js", nil)) {
		t.Error("GET /passphrase-check.js not guard-exempt")
	}
	if guardExempt(httptest.NewRequest("POST", "/passphrase-check.js", nil)) {
		t.Error("POST /passphrase-check.js guard-exempt, want GET/HEAD only")
	}
}

// Placeholder BACKEND_URL/AUTH_URL origins earn no trust.
func TestExactOriginRejectsExamplePlaceholders(t *testing.T) {
	for _, raw := range []string{
		"https://example.com", "https://api.example.com:8065",
		"https://example.org", "https://panel.example.net",
		"https://foo.example",
	} {
		if got := exactOrigin(raw); got != "" {
			t.Errorf("exactOrigin(%q) = %q, want placeholder rejected", raw, got)
		}
	}
	if got := exactOrigin("https://api.vault.test:8065"); got != "https://api.vault.test:8065" {
		t.Errorf("exactOrigin(real) = %q, want kept", got)
	}
}

// Ticket claims must carry sub=admin like every other token.
func TestDownloadTicketRequiresAdminSub(t *testing.T) {
	cfg := testConfig(t)
	mint := func(sub string) string {
		enc := base64.RawURLEncoding
		header, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
		claims, _ := json.Marshal(map[string]interface{}{
			"sub": sub, "scope": "download", "fileId": "file123",
			"sv": cfg.SessionVersion(), "jti": "test-session-jti",
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		})
		signing := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
		mac := hmac.New(sha256.New, []byte(cfg.SecretKey()))
		mac.Write([]byte(signing))
		return signing + "." + enc.EncodeToString(mac.Sum(nil))
	}
	handler := RequireDownloadAuth(cfg)(okHandler())
	serve := func(ticket string) int {
		req := httptest.NewRequest("GET", "/api/download/file123?ticket="+ticket, nil)
		req.SetPathValue("file_id", "file123")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := serve(mint("admin")); code != http.StatusOK {
		t.Errorf("sub=admin ticket: got %d, want 200", code)
	}
	for _, sub := range []string{"", "viewer", "Admin"} {
		if code := serve(mint(sub)); code != http.StatusUnauthorized {
			t.Errorf("sub=%q ticket: got %d, want 401", sub, code)
		}
	}
}
