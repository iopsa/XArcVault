package middleware

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
)

// domainOnlyConfig is testConfig with admin_domain_only set as given.
func domainOnlyConfig(t *testing.T, domainOnly bool) *config.Config {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	path := filepath.Join(dir, "oauth_config.json")
	only := "false"
	if domainOnly {
		only = "true"
	}
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"abc","admin_domain_only":` + only + `,"admin_password_hash":"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminDomainOnly() != domainOnly {
		t.Fatalf("AdminDomainOnly = %v, want %v", cfg.AdminDomainOnly(), domainOnly)
	}
	return cfg
}

func TestMaxBodyDeclaredOversize413(t *testing.T) {
	called := false
	handler := MaxBody(10)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write(body)
	}))

	// Declared length over the cap: 413 before the handler, even
	// though the actual bytes present are few (a trickling sender
	// must not get the handler run on its say-so).
	req := httptest.NewRequest("POST", "/api/folder", strings.NewReader("hi"))
	req.ContentLength = 100
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || called {
		t.Fatalf("declared oversize: code=%d called=%v, want 413/false", rec.Code, called)
	}
	if !strings.Contains(rec.Body.String(), `"detail"`) {
		t.Fatalf("413 body not JSON detail: %s", rec.Body.String())
	}
	if rec.Header().Get("Connection") != "close" {
		t.Fatalf("413 Connection = %q, want close", rec.Header().Get("Connection"))
	}

	// Declared exactly at the cap passes and the body is readable.
	req = httptest.NewRequest("POST", "/api/folder", strings.NewReader("0123456789"))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "0123456789" {
		t.Fatalf("at cap: code=%d body=%q, want 200/0123456789", rec.Code, rec.Body.String())
	}
}

func TestMaxBodyIgnoredDrainsAndCaps(t *testing.T) {
	var gotBody, gotStepUp string
	called := false
	handler := MaxBodyIgnored(10)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		gotStepUp = r.Header.Get("X-Step-Up-Password")
		w.WriteHeader(http.StatusOK)
	}))

	// Small body is drained before the handler; the handler sees an
	// empty body and step-up headers are untouched.
	req := httptest.NewRequest("DELETE", "/api/files/x", strings.NewReader("{}"))
	req.Header.Set("X-Step-Up-Password", "hunter2")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !called || gotBody != "" || gotStepUp != "hunter2" {
		t.Fatalf("drain small: code=%d called=%v body=%q stepup=%q", rec.Code, called, gotBody, gotStepUp)
	}

	// No body passes straight through.
	called = false
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("DELETE", "/api/files/x", nil))
	if rec.Code != http.StatusOK || !called {
		t.Fatalf("no body: code=%d called=%v, want 200/true", rec.Code, called)
	}

	// Declared oversize: 413, handler not called.
	called = false
	req = httptest.NewRequest("DELETE", "/api/files/x", strings.NewReader("hi"))
	req.ContentLength = 100
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || called {
		t.Fatalf("declared oversize: code=%d called=%v, want 413/false", rec.Code, called)
	}

	// Chunked (undeclared) oversize: drained up to the cap, then 413.
	called = false
	req = httptest.NewRequest("DELETE", "/api/files/x", strings.NewReader(strings.Repeat("x", 100)))
	req.ContentLength = -1
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || called {
		t.Fatalf("chunked oversize: code=%d called=%v, want 413/false", rec.Code, called)
	}

	// Truncated declared body: 400, handler not called.
	called = false
	req = httptest.NewRequest("DELETE", "/api/files/x", strings.NewReader("abc"))
	req.ContentLength = 10
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || called {
		t.Fatalf("truncated: code=%d called=%v, want 400/false", rec.Code, called)
	}
}

// A slow-trickle body on a body-ignoring route is cut by the drain
// deadline (408) and the handler never runs — for both chunked and
// declared-length senders. Real server: httptest recorders cannot
// carry a read deadline.
func TestMaxBodyIgnoredTrickleTimeout(t *testing.T) {
	old := ignoredBodyDrainTimeout
	ignoredBodyDrainTimeout = 300 * time.Millisecond
	defer func() { ignoredBodyDrainTimeout = old }()

	called := make(chan struct{}, 1)
	srv := httptest.NewServer(MaxBodyIgnored(1 << 20)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called <- struct{}{}
		w.WriteHeader(http.StatusOK)
	})))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	for name, head := range map[string]string{
		"chunked":  "DELETE /api/files/x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
		"declared": "DELETE /api/files/x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nhello",
	} {
		conn, err := net.DialTimeout("tcp", u.Host, 2*time.Second)
		if err != nil {
			t.Fatalf("%s: dial: %v", name, err)
		}
		start := time.Now()
		if _, err := io.WriteString(conn, head); err != nil {
			t.Fatalf("%s: write: %v", name, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		elapsed := time.Since(start)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("%s: read response: %v (elapsed %v)", name, err, elapsed)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusRequestTimeout {
			t.Fatalf("%s: status=%d body=%s, want 408", name, resp.StatusCode, body)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("%s: trickle held for %v, want deadline cut", name, elapsed)
		}
	}
	select {
	case <-called:
		t.Fatal("handler ran for a trickling body")
	default:
	}
}

func TestBearerCaseInsensitiveAndCookieFallback(t *testing.T) {
	cfg := testConfig(t)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	expired, err := crypto.SignAdmin(cfg.SecretKey(), -time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	var downstreamAuth string
	handler := RequireAuth(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	serve := func(auth string, cookie string) int {
		req := httptest.NewRequest("GET", "/api/files", nil)
		req.Host = "localhost:3098"
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	for _, auth := range []string{"bearer " + token, "BEARER " + token, "BeArEr  " + token, "Bearer\t" + token} {
		if code := serve(auth, ""); code != http.StatusOK {
			t.Errorf("auth %q...: got %d, want 200", auth[:7], code)
		}
		if downstreamAuth != "Bearer "+token {
			t.Errorf("downstream Authorization = %q, want canonical Bearer form", downstreamAuth)
		}
	}
	// Invalid/expired Bearer must not shadow a valid cookie; the
	// downstream header is rewritten to the winning (cookie) token
	// so handler session rechecks see the authenticated session.
	for _, auth := range []string{"Bearer not-a-token", "bearer " + expired, "Bearer "} {
		if code := serve(auth, token); code != http.StatusOK {
			t.Errorf("invalid bearer %q + valid cookie: got %d, want 200", auth, code)
		}
		if downstreamAuth != "Bearer "+token {
			t.Errorf("fallback downstream Authorization = %q, want winning token", downstreamAuth)
		}
	}
	if code := serve("Bearer not-a-token", "also-garbage"); code != http.StatusUnauthorized {
		t.Errorf("both invalid: got %d, want 401", code)
	}
	if code := serve("", ""); code != http.StatusUnauthorized {
		t.Errorf("no credentials: got %d, want 401", code)
	}
	if code := serve("Basic "+token, ""); code != http.StatusUnauthorized {
		t.Errorf("wrong scheme: got %d, want 401", code)
	}
}

func TestRequireAuthAdminDomainOnly(t *testing.T) {
	cfg := domainOnlyConfig(t, true)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	handler := RequireAuth(cfg)(okHandler())
	serve := func(host, auth string) int {
		req := httptest.NewRequest("GET", "/api/files", nil)
		req.Host = host
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	// Existing loopback-host sessions are cut, by every spelling
	// the login gate blocks.
	for _, host := range []string{"localhost:3098", "127.0.0.1:3098", "[::1]:3098", "127.0.0.2:3098", "foo.localhost:3098", ""} {
		if code := serve(host, "Bearer "+token); code != http.StatusForbidden {
			t.Errorf("loopback host %q: got %d, want 403", host, code)
		}
	}
	// Domain sessions unaffected; unauthenticated stays 401.
	if code := serve("vault.test", "Bearer "+token); code != http.StatusOK {
		t.Errorf("domain host: got %d, want 200", code)
	}
	if code := serve("localhost:3098", ""); code != http.StatusUnauthorized {
		t.Errorf("unauth loopback: got %d, want 401", code)
	}
	if code := serve("localhost:3098", "Bearer garbage"); code != http.StatusUnauthorized {
		t.Errorf("invalid token loopback: got %d, want 401", code)
	}

	// IsAdminRequest follows the same gate.
	req := httptest.NewRequest("GET", "/api/health", nil)
	req.Host = "localhost:3098"
	req.Header.Set("Authorization", "Bearer "+token)
	if IsAdminRequest(cfg, req) {
		t.Error("IsAdminRequest true on loopback with domain-only on")
	}
	req.Host = "vault.test"
	if !IsAdminRequest(cfg, req) {
		t.Error("IsAdminRequest false on domain host")
	}

	// Download: admin session cut on loopback, ticket still passes.
	dl := RequireDownloadAuth(cfg)(okHandler())
	serveDL := func(host, auth string) int {
		req := httptest.NewRequest("GET", "/api/download/file123", nil)
		req.Host = host
		req.SetPathValue("file_id", "file123")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		dl.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := serveDL("localhost:3098", "Bearer "+token); code != http.StatusForbidden {
		t.Errorf("download admin loopback: got %d, want 403", code)
	}
	if code := serveDL("vault.test", "Bearer "+token); code != http.StatusOK {
		t.Errorf("download admin domain: got %d, want 200", code)
	}
	if code := serveDL("localhost:3098", "Bearer "+boundTicket(t, cfg, "file123")); code != http.StatusOK {
		t.Errorf("download ticket loopback: got %d, want 200", code)
	}

	// Gate off: loopback session works as before.
	off := domainOnlyConfig(t, false)
	offToken, err := crypto.SignAdmin(off.SecretKey(), time.Minute, off.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest("GET", "/api/files", nil)
	req.Host = "localhost:3098"
	req.Header.Set("Authorization", "Bearer "+offToken)
	rec := httptest.NewRecorder()
	RequireAuth(off)(okHandler()).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("domain-only off loopback: got %d, want 200", rec.Code)
	}
}

// An invalid Bearer token + valid cookie is cookie-authenticated
// (RequireAuth fallback), so the CSRF origin check must apply; a
// valid Bearer token remains non-ambient and skips it.
func TestCSRFInvalidBearerDoesNotSkipOriginCheck(t *testing.T) {
	t.Setenv("APP_DOMAIN", "vault.test")
	t.Setenv("PORT", "3098")
	cfg := testConfig(t)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	handler := New(cfg).Wrap(okHandler())
	serve := func(auth string) int {
		req := httptest.NewRequest("POST", "/api/folder", nil)
		req.Host = "vault.test"
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("Origin", "https://evil.com")
		req.Header.Set("Authorization", auth)
		req.AddCookie(&http.Cookie{Name: SecureSessionCookieName, Value: token})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := serve("Bearer garbage"); code != http.StatusForbidden {
		t.Errorf("invalid bearer + cookie, foreign origin: got %d, want 403", code)
	}
	if code := serve("Bearer " + token); code != http.StatusOK {
		t.Errorf("valid bearer + cookie, foreign origin: got %d, want 200", code)
	}
	if code := serve("bearer " + token); code != http.StatusOK {
		t.Errorf("valid lowercase bearer + cookie, foreign origin: got %d, want 200", code)
	}
}
