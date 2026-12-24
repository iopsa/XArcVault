package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
)

// M1c: split-origin preflight must allow If-Match (settings version
// token) and X-Backup-Passphrase-B64 (backup passphrase), and actual
// responses must expose every non-safelisted header static/app.js
// reads cross-origin.
func TestCORSPreflightAndExposeHeaders(t *testing.T) {
	t.Setenv("APP_DOMAIN", "vault.test")
	t.Setenv("PORT", "3098")
	t.Setenv("BACKEND_URL", "https://api.vault.test")
	handler := New(testConfig(t)).Wrap(okHandler())

	req := httptest.NewRequest("OPTIONS", "/api/admin/settings", nil)
	req.Host = "api.vault.test"
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Origin", "https://vault.test")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "If-Match, X-Backup-Passphrase-B64")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight: got %d, want 204", rec.Code)
	}
	allow := rec.Header().Get("Access-Control-Allow-Headers")
	for _, want := range []string{"If-Match", "X-Backup-Passphrase-B64", "Range"} {
		if !strings.Contains(allow, want) {
			t.Errorf("Allow-Headers = %q, want %s", allow, want)
		}
	}

	req = httptest.NewRequest("GET", "/api/admin/backup", nil)
	req.Host = "api.vault.test"
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Origin", "https://vault.test")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	expose := rec.Header().Get("Access-Control-Expose-Headers")
	for _, want := range []string{
		"Content-Disposition", "Content-Range", "ETag", "Retry-After",
		"X-Backup-Warnings", "X-Backup-Warning", "X-Export-Warnings", "X-Warning",
	} {
		if !strings.Contains(expose, want) {
			t.Errorf("Expose-Headers = %q, want %s", expose, want)
		}
	}
}

// M2c/M3c: a successful inline preview is CORP cross-origin (panel on
// a different registrable domain than the backend can still render
// img/video/audio) under COEP credentialless; attachment and error
// responses keep CORP same-origin.
func TestInlinePreviewCORPCrossOriginOnlyOnSuccess(t *testing.T) {
	t.Setenv("APP_DOMAIN", "vault.test")
	t.Setenv("PORT", "3098")
	cfg := testConfig(t)
	serve := func(target string, status int, disposition string) *httptest.ResponseRecorder {
		handler := New(cfg).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Disposition", disposition)
			w.WriteHeader(status)
			_, _ = w.Write([]byte("x"))
		}))
		req := httptest.NewRequest("GET", target, nil)
		req.Host = "api.vault.test"
		req.RemoteAddr = "127.0.0.1:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	inline := `inline; filename="doc.pdf"`
	attachment := `attachment; filename="doc.pdf"`

	rec := serve("/api/download/file123?inline=1", http.StatusOK, inline)
	if got := rec.Header().Get("Cross-Origin-Resource-Policy"); got != "cross-origin" {
		t.Errorf("inline 200 CORP = %q, want cross-origin", got)
	}
	if got := rec.Header().Get("Cross-Origin-Embedder-Policy"); got != "credentialless" {
		t.Errorf("inline 200 COEP = %q, want credentialless", got)
	}
	rec = serve("/api/download/file123?inline=1", http.StatusPartialContent, inline)
	if got := rec.Header().Get("Cross-Origin-Resource-Policy"); got != "cross-origin" {
		t.Errorf("inline 206 CORP = %q, want cross-origin", got)
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"attachment":   serve("/api/download/file123", http.StatusOK, attachment),
		"inline error": serve("/api/download/file123?inline=1", http.StatusUnauthorized, inline),
		"panel":        serve("/", http.StatusOK, ""),
	} {
		if got := rec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
			t.Errorf("%s CORP = %q, want same-origin", name, got)
		}
	}
}

// Multicast forwarded addresses are never a client identity.
func TestClientIPRejectsMulticastForwarded(t *testing.T) {
	SetTrustCFConnectingIP(true)
	defer SetTrustCFConnectingIP(false)
	for _, v := range []string{"224.0.0.1", "239.1.2.3", "ff02::1", "ff05::1:3"} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "127.0.0.1:5555"
		req.Header.Set("CF-Connecting-IP", v)
		req.Header.Set("X-Forwarded-For", "203.0.113.2")
		if got := ClientIP(req); got != "203.0.113.2" {
			t.Errorf("CF %s: ClientIP = %q, want XFF fallback 203.0.113.2", v, got)
		}
		req = httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "127.0.0.1:5555"
		req.Header.Set("X-Forwarded-For", "198.51.100.1, "+v)
		if got := ClientIP(req); got != "127.0.0.1" {
			t.Errorf("XFF rightmost %s: ClientIP = %q, want peer 127.0.0.1", v, got)
		}
	}
}

// M7: IPv6 identities arriving via the trusted proxy bucket by /64
// in the middleware limiter, same as direct peers.
func TestLimiterIPv6ForwardedBucketBy64(t *testing.T) {
	SetTrustCFConnectingIP(true)
	defer SetTrustCFConnectingIP(false)
	limiter := NewLimiter(2, time.Minute, "blocked", false)
	handler := limiter.Wrap(okHandler())
	serve := func(cf string) int {
		req := httptest.NewRequest("GET", "/api/files", nil)
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("CF-Connecting-IP", cf)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := serve("2001:db8:1:2::1"); code != http.StatusOK {
		t.Fatalf("first: %d", code)
	}
	if code := serve("2001:db8:1:2:ffff::99"); code != http.StatusOK {
		t.Fatalf("same /64 second: %d", code)
	}
	if code := serve("2001:db8:1:2::3"); code != http.StatusTooManyRequests {
		t.Fatalf("same /64 third: got %d, want 429", code)
	}
	if code := serve("2001:db8:1:3::1"); code != http.StatusOK {
		t.Fatalf("different /64: got %d, want 200", code)
	}
}

// Plain cookie fallback is rejected on a secure app-domain request
// (sibling-subdomain plant), kept on plain-HTTP loopback.
func TestPlainCookieRejectedOnSecureRequest(t *testing.T) {
	cfg := testConfig(t)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	handler := RequireAuth(cfg)(okHandler())
	serve := func(host, cookieName string) int {
		req := httptest.NewRequest("GET", "/api/files", nil)
		req.Host = host
		req.RemoteAddr = "127.0.0.1:1234"
		req.AddCookie(&http.Cookie{Name: cookieName, Value: token})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := serve("vault.test", SessionCookieName); code != http.StatusUnauthorized {
		t.Errorf("plain cookie on secure host: got %d, want 401", code)
	}
	if code := serve("api.vault.test", SessionCookieName); code != http.StatusUnauthorized {
		t.Errorf("plain cookie on secure subdomain: got %d, want 401", code)
	}
	if code := serve("vault.test", SecureSessionCookieName); code != http.StatusOK {
		t.Errorf("__Host- cookie on secure host: got %d, want 200", code)
	}
	if code := serve("localhost:3098", SessionCookieName); code != http.StatusOK {
		t.Errorf("plain cookie on loopback HTTP: got %d, want 200", code)
	}
}

// Loopback/empty Host bypasses the app-domain check only from a
// loopback peer.
func TestLoopbackHostRequiresLoopbackPeer(t *testing.T) {
	t.Setenv("APP_DOMAIN", "vault.test")
	handler := New(testConfig(t)).Wrap(okHandler())
	serve := func(host, peer string) int {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = host
		req.RemoteAddr = peer
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, host := range []string{"localhost:3098", "127.0.0.1:3098", "[::1]:3098", ""} {
		if code := serve(host, "203.0.113.9:1234"); code != http.StatusForbidden {
			t.Errorf("host %q from remote peer: got %d, want 403", host, code)
		}
		if code := serve(host, "127.0.0.1:1234"); code != http.StatusOK {
			t.Errorf("host %q from loopback peer: got %d, want 200", host, code)
		}
	}
	if code := serve("vault.test", "203.0.113.9:1234"); code != http.StatusOK {
		t.Errorf("app host from remote peer: got %d, want 200", code)
	}
}

// The unset-APP_DOMAIN placeholder example.com is not trusted: no
// credentialed CORS, no host access; loopback still works.
func TestUnsetAppDomainPlaceholderNotTrusted(t *testing.T) {
	// Explicitly setting the placeholder is equally untrusted.
	t.Setenv("APP_DOMAIN", "example.com")
	t.Setenv("PORT", "3098")
	handler := New(testConfig(t)).Wrap(okHandler())

	req := httptest.NewRequest("GET", "/api/files", nil)
	req.Host = "example.com"
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Origin", "https://example.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("placeholder host: got %d, want 403", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("placeholder origin ACAO = %q, want denied", got)
	}

	req = httptest.NewRequest("GET", "/", nil)
	req.Host = "localhost:3098"
	req.RemoteAddr = "127.0.0.1:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("loopback fresh install: got %d, want 200", rec.Code)
	}
}

// Flood guard: preflight, host and CSRF rejections count in Wrap's
// light bucket; normal traffic does not, and health/static GETs are
// never 429'd by the guard.
func TestRejectionGuardFlood(t *testing.T) {
	t.Setenv("APP_DOMAIN", "vault.test")
	t.Setenv("PORT", "3098")
	cfg := testConfig(t)
	newHandler := func() http.Handler {
		m := New(cfg)
		m.rejectLimiter = NewLimiter(3, time.Minute, "blocked", true)
		return m.Wrap(okHandler())
	}
	serve := func(handler http.Handler, mutate func(*http.Request)) int {
		req := httptest.NewRequest("GET", "/api/files", nil)
		req.Host = "vault.test"
		req.RemoteAddr = "203.0.113.7:1234"
		mutate(req)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	// Preflight flood (disallowed origin).
	handler := newHandler()
	preflight := func(r *http.Request) {
		r.Method = "OPTIONS"
		r.Header.Set("Origin", "https://evil.com")
		r.Header.Set("Access-Control-Request-Method", "GET")
	}
	for i := 0; i < 3; i++ {
		if code := serve(handler, preflight); code != http.StatusNoContent {
			t.Fatalf("preflight %d: got %d, want 204", i, code)
		}
	}
	if code := serve(handler, preflight); code != http.StatusTooManyRequests {
		t.Fatalf("preflight flood: got %d, want 429", code)
	}
	// Health/static exempt from the guard 429; API is not.
	if code := serve(handler, func(r *http.Request) { r.URL.Path = "/api/health" }); code != http.StatusOK {
		t.Errorf("health after guard exhaustion: got %d, want 200", code)
	}
	if code := serve(handler, func(r *http.Request) { r.URL.Path = "/style.css" }); code != http.StatusOK {
		t.Errorf("static after guard exhaustion: got %d, want 200", code)
	}
	if code := serve(handler, func(r *http.Request) {}); code != http.StatusTooManyRequests {
		t.Errorf("api after guard exhaustion: got %d, want 429", code)
	}

	// Host-check flood.
	handler = newHandler()
	foreign := func(r *http.Request) { r.Host = "foreign.example" }
	for i := 0; i < 3; i++ {
		if code := serve(handler, foreign); code != http.StatusForbidden {
			t.Fatalf("foreign host %d: got %d, want 403", i, code)
		}
	}
	if code := serve(handler, foreign); code != http.StatusTooManyRequests {
		t.Fatalf("host flood: got %d, want 429", code)
	}

	// CSRF flood.
	handler = newHandler()
	csrf := func(r *http.Request) {
		r.Method = "POST"
		r.Header.Set("Origin", "https://evil.com")
		r.AddCookie(&http.Cookie{Name: SecureSessionCookieName, Value: "x"})
	}
	for i := 0; i < 3; i++ {
		if code := serve(handler, csrf); code != http.StatusForbidden {
			t.Fatalf("csrf %d: got %d, want 403", i, code)
		}
	}
	if code := serve(handler, csrf); code != http.StatusTooManyRequests {
		t.Fatalf("csrf flood: got %d, want 429", code)
	}

	// Normal traffic is released, never counted.
	handler = newHandler()
	for i := 0; i < 10; i++ {
		if code := serve(handler, func(r *http.Request) {}); code != http.StatusOK {
			t.Fatalf("normal %d: got %d, want 200", i, code)
		}
	}
}
