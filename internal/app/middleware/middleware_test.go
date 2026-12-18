package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNormalizeAppDomain(t *testing.T) {
	cases := map[string]string{
		"example.com":                 "example.com",
		"  Example.COM. ":             "example.com",
		"https://Example.com:8443/ui": "example.com",
		".example.com":                "example.com",
		"api.example.com":             "api.example.com",
		"":                            "",
		"exa mple.com":                "",
		"example.com; script-src *":   "",
		"-bad.example.com":            "",
		"example..com":                "",
		"https://user@example.com/":   "example.com",
	}
	for in, want := range cases {
		if got := NormalizeAppDomain(in); got != want {
			t.Errorf("NormalizeAppDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

// Exact-origin CORS: apex + loopback at the configured port are
// trusted; api.<domain> is NOT trusted by default (only when
// configured as BACKEND_URL/AUTH_URL, see
// TestAPITrustOnlyWhenConfigured), and neither are sibling
// subdomains or other loopback ports.
func TestExactOriginCORS(t *testing.T) {
	t.Setenv("APP_DOMAIN", "https://Vault.test/")
	t.Setenv("PORT", "3098")
	cfg := testConfig(t)
	handler := New(cfg).Wrap(okHandler())

	serve := func(origin, host string) string {
		req := httptest.NewRequest("GET", "/api/files", nil)
		req.Host = host
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Header().Get("Access-Control-Allow-Origin")
	}

	allowed := []struct{ origin, host string }{
		{"https://vault.test", "api.vault.test"},
		{"http://localhost:3098", "localhost:3098"},
		{"http://127.0.0.1:3098", "127.0.0.1:3098"},
		{"http://[::1]:3098", "[::1]:3098"},
		// Exact same origin on a subdomain panel host.
		{"https://panel.vault.test", "panel.vault.test"},
	}
	for _, c := range allowed {
		// Same-origin subdomain case needs the proxy proto to be https.
		req := httptest.NewRequest("GET", "/api/files", nil)
		req.Host = c.host
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("Origin", c.origin)
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != c.origin {
			t.Errorf("origin %s host %s: ACAO=%q, want allowed", c.origin, c.host, got)
		}
	}

	denied := []struct{ origin, host string }{
		{"https://api.vault.test", "vault.test"},      // api not configured
		{"https://api.vault.test:8065", "vault.test"}, // api:8065 not configured
		{"https://evil.vault.test", "api.vault.test"}, // sibling subdomain
		{"https://vault.test.evil.com", "vault.test"}, // lookalike
		{"http://localhost:9999", "localhost:3098"},   // other local port
		{"http://127.0.0.1:8080", "127.0.0.1:3098"},   // other local port
		{"https://vault.test:8443", "api.vault.test"}, // non-enumerated port
		{"http://vault.test", "api.vault.test"},       // plain http apex
	}
	for _, c := range denied {
		if got := serve(c.origin, c.host); got != "" {
			t.Errorf("origin %s host %s: ACAO=%q, want denied", c.origin, c.host, got)
		}
	}
}

// X-Forwarded-Proto is trusted only from a loopback peer; from anywhere
// else it is stripped and cannot force Secure/HSTS treatment.
func TestSecureRequestTrustsOnlyLoopbackProxy(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "localhost:3098" // loopback host: no forced Secure
	req.RemoteAddr = "203.0.113.9:5555"
	req.Header.Set("X-Forwarded-Proto", "https")
	if IsSecureRequest(req) {
		t.Fatal("XFP from non-loopback peer must not count as secure")
	}
	req.RemoteAddr = "127.0.0.1:5555"
	if !IsSecureRequest(req) {
		t.Fatal("XFP https from loopback proxy should count as secure")
	}
	req.RemoteAddr = "[::1]:5555"
	if !IsSecureRequest(req) {
		t.Fatal("XFP https from [::1] proxy should count as secure")
	}
}

func TestClientIPIgnoresSpoofedXFF(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "203.0.113.9:5555"
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	if got := ClientIP(req); got != "203.0.113.9" {
		t.Fatalf("spoofed XFF: got %s, want peer IP", got)
	}
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("X-Forwarded-For", "garbage, 198.51.100.1")
	if got := ClientIP(req); got != "198.51.100.1" {
		t.Fatalf("loopback proxy XFF: got %s, want 198.51.100.1", got)
	}
	// Rightmost entry loopback: fall back to the peer, never scan
	// left into client-supplied entries.
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 127.0.0.1")
	if got := ClientIP(req); got != "127.0.0.1" {
		t.Fatalf("rightmost-loopback XFF: got %s, want peer 127.0.0.1", got)
	}
}

func TestSecurityHeadersHSTSAndNoStore(t *testing.T) {
	cfg := testConfig(t)
	handler := New(cfg).Wrap(okHandler())

	req := httptest.NewRequest("GET", "/api/files", nil)
	req.Host = "vault.test"
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Error("HSTS missing on HTTPS request")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("API response must be no-store")
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "*.") {
		t.Errorf("CSP must not contain subdomain wildcards: %s", csp)
	}

	req = httptest.NewRequest("GET", "/api/files", nil)
	req.Host = "localhost:3098"
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("X-Forwarded-Proto", "https") // spoof attempt, stripped
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS must not be set from spoofed XFP")
	}
}

func TestHostCheckIPv6Loopback(t *testing.T) {
	// Explicitly configured: the unset placeholder vault.test is
	// not trusted (see M.appDomain).
	t.Setenv("APP_DOMAIN", "vault.test")
	cfg := testConfig(t)
	handler := New(cfg).Wrap(okHandler())
	for host, want := range map[string]int{
		"[::1]:3098":       http.StatusOK,
		"localhost:3098":   http.StatusOK,
		"vault.test.":      http.StatusOK,
		"foreign.example":  http.StatusForbidden,
		"203.0.113.9:3098": http.StatusForbidden,
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = host
		req.RemoteAddr = "127.0.0.1:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("host %s: got %d, want %d", host, rec.Code, want)
		}
	}
}

func TestSemaphoreBoundsConcurrency(t *testing.T) {
	release := make(chan struct{})
	handler := NewSemaphore(1, "busy").Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("POST", "/api/upload", nil))
		done <- rec.Code
	}()
	time.Sleep(50 * time.Millisecond)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("POST", "/api/upload", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second concurrent upload: got %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("semaphore rejection must carry Retry-After")
	}
	close(release)
	if code := <-done; code != http.StatusOK {
		t.Fatalf("first upload: got %d, want 200", code)
	}
}

func TestLimiterRetryAfter(t *testing.T) {
	handler := NewLimiter(1, time.Minute, "blocked", false).Wrap(okHandler())
	for i, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
		req := httptest.NewRequest("GET", "/api/files", nil)
		req.RemoteAddr = "203.0.113.7:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("request %d: got %d, want %d", i, rec.Code, want)
		}
		if want == http.StatusTooManyRequests && rec.Header().Get("Retry-After") == "" {
			t.Error("429 must carry Retry-After")
		}
	}
}
