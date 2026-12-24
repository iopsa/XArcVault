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

// Round 13 tests: slow-body guard (M1), download must-change
// effective override (M2), local-host alignment, and the
// performance-pass invariants (derived-origins cache, limiter
// running weight, status recorder first-write-wins).

func round13Config(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	t.Setenv("APP_DOMAIN", "vault.test")
	t.Setenv("BACKEND_URL", "https://api.vault.test")
	path := filepath.Join(dir, "oauth_config.json")
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"abc","admin_password_hash":"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func round13Request(method, path string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, path, body)
	req.Host = "vault.test"
	req.RemoteAddr = "127.0.0.1:1234"
	return req
}

// Early answers with an unread body must carry Connection: close,
// whatever layer answers and whatever the method; a body read to
// completion (or exactly to its declared length) must not.
func TestSlowBodyGuardEarlyRejects(t *testing.T) {
	cfg := round13Config(t)
	early := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	readAll := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	})
	readExact := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, r.ContentLength)
		_, _ = io.ReadFull(r.Body, buf) // never probes for EOF
		w.WriteHeader(http.StatusOK)
	})

	cases := []struct {
		name    string
		handler http.Handler
		req     func() *http.Request
		want    string // Connection header
	}{
		{"post unread", New(cfg).Wrap(early),
			func() *http.Request { return round13Request("POST", "/api/auth/login", strings.NewReader(`{"x":1}`)) }, "close"},
		{"get with body unread", New(cfg).Wrap(early),
			func() *http.Request { return round13Request("GET", "/api/files", strings.NewReader("hello")) }, "close"},
		{"head with body unread", New(cfg).Wrap(early),
			func() *http.Request { return round13Request("HEAD", "/api/files", strings.NewReader("hello")) }, "close"},
		{"chunked unread", New(cfg).Wrap(early),
			func() *http.Request {
				r := round13Request("POST", "/api/auth/login", strings.NewReader("hello"))
				r.ContentLength = -1
				return r
			}, "close"},
		{"post read fully", New(cfg).Wrap(readAll),
			func() *http.Request { return round13Request("POST", "/api/auth/login", strings.NewReader(`{"x":1}`)) }, ""},
		{"post read exact length", New(cfg).Wrap(readExact),
			func() *http.Request { return round13Request("POST", "/api/auth/login", strings.NewReader(`{"x":1}`)) }, ""},
		{"get no body", New(cfg).Wrap(early),
			func() *http.Request { return round13Request("GET", "/api/files", nil) }, ""},
		{"post empty body", New(cfg).Wrap(early),
			func() *http.Request { return round13Request("POST", "/api/auth/login", strings.NewReader("")) }, ""},
		{"host reject with body", New(cfg).Wrap(early),
			func() *http.Request {
				r := round13Request("POST", "/api/auth/login", strings.NewReader("hello"))
				r.Host = "evil.example"
				return r
			}, "close"},
		{"preflight with body", New(cfg).Wrap(early),
			func() *http.Request {
				r := round13Request("OPTIONS", "/api/files", strings.NewReader("hello"))
				r.Header.Set("Origin", "https://evil.example")
				return r
			}, "close"},
		{"csrf reject with body", New(cfg).Wrap(early),
			func() *http.Request {
				r := round13Request("POST", "/api/folder", strings.NewReader("hello"))
				r.Header.Set("Origin", "https://evil.example")
				r.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "x"})
				return r
			}, "close"},
		{"auth 401 with body", New(cfg).Wrap(RequireAuth(cfg)(early)),
			func() *http.Request { return round13Request("POST", "/api/folder", strings.NewReader("hello")) }, "close"},
		{"404 with body", New(cfg).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})),
			func() *http.Request { return round13Request("GET", "/nope", strings.NewReader("hello")) }, "close"},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		c.handler.ServeHTTP(rec, c.req())
		if got := rec.Header().Get("Connection"); got != c.want {
			t.Errorf("%s: Connection = %q, want %q (status %d)", c.name, got, c.want, rec.Code)
		}
	}

	// Limiter 429 with an unread body (the limiter sits inside Wrap).
	limiter := NewLimiter(1, time.Minute, "blocked", false)
	limited := New(cfg).Wrap(limiter.Wrap(early))
	rec := httptest.NewRecorder()
	limited.ServeHTTP(rec, round13Request("POST", "/api/folder", nil))
	rec = httptest.NewRecorder()
	limited.ServeHTTP(rec, round13Request("POST", "/api/folder", strings.NewReader("hello")))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Connection") != "close" {
		t.Errorf("limiter 429: code=%d Connection=%q, want 429/close", rec.Code, rec.Header().Get("Connection"))
	}

	// An informational response does not decide: 103, read the
	// body, then 200 keeps keep-alive.
	info := New(cfg).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	rec = httptest.NewRecorder()
	info.ServeHTTP(rec, round13Request("POST", "/api/auth/login", strings.NewReader("hello")))
	if got := rec.Header().Get("Connection"); got != "" {
		t.Errorf("103 then read: Connection = %q, want keep-alive", got)
	}
}

// Real-server trickle: the early response arrives promptly with
// Connection: close and the server closes the connection without
// waiting for the rest of the declared body; a fully-read body
// keeps the connection reusable.
func TestSlowBodyGuardRealServerTrickle(t *testing.T) {
	cfg := round13Config(t)
	handler := New(cfg).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/read" {
			_, _ = io.Copy(io.Discard, r.Body)
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	}))
	srv := httptest.NewServer(handler)
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	// Trickle: declare 100 bytes, send 5, never send the rest.
	conn, err := net.DialTimeout("tcp", u.Host, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	if _, err := io.WriteString(conn,
		"POST /early HTTP/1.1\r\nHost: vault.test\r\nContent-Length: 100\r\n\r\nhello"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read early response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("early response = %d %q", resp.StatusCode, body)
	}
	if !resp.Close {
		t.Fatal("early response did not carry Connection: close")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("early response held for %v by trickling body", elapsed)
	}
	// Server closes its side: next read is EOF, not a hang.
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("after Connection: close response, read err = %v, want EOF", err)
	}
	_ = conn.Close()

	// Fully read body: keep-alive, second request on same conn.
	conn, err = net.DialTimeout("tcp", u.Host, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br = bufio.NewReader(conn)
	for i := 0; i < 2; i++ {
		if _, err := io.WriteString(conn,
			"POST /read HTTP/1.1\r\nHost: vault.test\r\nContent-Length: 5\r\n\r\nhello"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("keep-alive request %d: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.Close || string(body) != "ok" {
			t.Fatalf("keep-alive request %d: close=%v body=%q", i, resp.Close, body)
		}
	}
}

// The guard writer preserves the optional interfaces and the
// ReaderFrom delegation; the no-body path passes the writer
// through untouched.
type readerFromRecorder struct {
	*httptest.ResponseRecorder
	readFromCalled bool
}

func (w *readerFromRecorder) ReadFrom(src io.Reader) (int64, error) {
	w.readFromCalled = true
	return io.Copy(w.ResponseRecorder, src)
}

func TestSlowBodyGuardWriterInterfaces(t *testing.T) {
	under := &readerFromRecorder{ResponseRecorder: httptest.NewRecorder()}
	var seen http.ResponseWriter
	guardSlowBody(under, round13Request("POST", "/x", strings.NewReader("hello")),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = w
			// Hide WriterTo so io.Copy takes the ReaderFrom path
			// (as it does for *os.File sendfile sources).
			_, _ = io.Copy(w, struct{ io.Reader }{strings.NewReader("payload")})
		}))
	if _, ok := seen.(io.ReaderFrom); !ok {
		t.Fatal("guard writer does not implement io.ReaderFrom")
	}
	if _, ok := seen.(http.Flusher); !ok {
		t.Fatal("guard writer does not implement http.Flusher")
	}
	if _, ok := seen.(http.Hijacker); !ok {
		t.Fatal("guard writer does not implement http.Hijacker")
	}
	if uw, ok := seen.(interface{ Unwrap() http.ResponseWriter }); !ok || uw.Unwrap() != http.ResponseWriter(under) {
		t.Fatal("guard writer Unwrap does not reach the underlying writer")
	}
	if !under.readFromCalled {
		t.Fatal("io.Copy did not delegate to underlying ReaderFrom")
	}
	if under.Body.String() != "payload" {
		t.Fatalf("body = %q", under.Body.String())
	}
	if under.Header().Get("Connection") != "close" {
		t.Fatal("unread body + implicit 200 via ReadFrom: want Connection: close")
	}

	// No body: writer passes through unwrapped.
	under2 := &readerFromRecorder{ResponseRecorder: httptest.NewRecorder()}
	guardSlowBody(under2, round13Request("GET", "/x", nil),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = w }))
	if seen != http.ResponseWriter(under2) {
		t.Fatal("no-body request writer was wrapped")
	}
}

// M2: the wired-in effective verdict gates the admin session even
// when cfg's own flag is clear; a download ticket still passes.
func TestDownloadAuthMustChangeEffectiveHook(t *testing.T) {
	cfg := round13Config(t)
	if cfg.MustChangePassword() {
		t.Fatal("fixture cfg unexpectedly must-change")
	}
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	serve := func(handler http.Handler, auth, ticket string) int {
		req := round13Request("GET", "/api/download/file1", nil)
		req.SetPathValue("file_id", "file1")
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		if ticket != "" {
			req.URL.RawQuery = "ticket=" + ticket
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	hooked := RequireDownloadAuthWithMustChange(cfg, func() bool { return true })(okHandler())
	if code := serve(hooked, token, ""); code != http.StatusForbidden {
		t.Fatalf("admin session under effective override: code=%d, want 403", code)
	}
	if code := serve(hooked, "", boundTicket(t, cfg, "file1")); code != http.StatusOK {
		t.Fatalf("ticket under effective override: code=%d, want 200", code)
	}
	clear := RequireDownloadAuthWithMustChange(cfg, func() bool { return false })(okHandler())
	if code := serve(clear, token, ""); code != http.StatusOK {
		t.Fatalf("admin session, no override: code=%d, want 200", code)
	}
	// The hook is not consulted for ticket-only downloads.
	consulted := false
	lazy := RequireDownloadAuthWithMustChange(cfg, func() bool { consulted = true; return true })(okHandler())
	if code := serve(lazy, "", boundTicket(t, cfg, "file1")); code != http.StatusOK || consulted {
		t.Fatalf("ticket-only: code=%d hookConsulted=%v, want 200/false", code, consulted)
	}
}

func TestIsLocalHostAlignment(t *testing.T) {
	for host, want := range map[string]bool{
		"": true, "localhost": true, "127.0.0.1": true, "[::1]": true,
		"::1": true, "127.0.0.2": true, "127.1.2.3": true,
		"dev.localhost": true, "vault.test": false,
		"192.168.1.1": false, "localhost.evil.example": false,
		"evillocalhost": false,
	} {
		if got := IsLocalHost(host); got != want {
			t.Errorf("IsLocalHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// Derived-origins cache: steady state reuses the published state;
// a stale key (settings changed BACKEND_URL/AUTH_URL) rebuilds.
func TestDerivedStateCache(t *testing.T) {
	cfg := round13Config(t)
	m := New(cfg)
	d1 := m.derivedState()
	if d2 := m.derivedState(); d2 != d1 {
		t.Fatal("derived state rebuilt without a config change")
	}
	if !d1.origins["https://vault.test"] || !d1.origins["https://api.vault.test"] {
		t.Fatalf("origins missing expected entries: %v", d1.origins)
	}
	if !strings.Contains(d1.cspNone, "https://api.vault.test") ||
		!strings.Contains(d1.cspNone, "frame-ancestors 'none'") {
		t.Fatalf("cached CSP wrong: %s", d1.cspNone)
	}
	if m.csp("'none'") != d1.cspNone || m.frameAncestors() != d1.frameAncestors {
		t.Fatal("csp/frameAncestors do not serve the cached strings")
	}
	// Simulate a settings change landing: stale key must rebuild.
	m.derived.Store(&derivedState{backend: "https://old.example", auth: ""})
	d3 := m.derivedState()
	if d3 == d1 || d3.backend != cfg.BackendURL() {
		t.Fatal("stale derived state not rebuilt after key change")
	}
}

// Limiter running weight stays exact across reserve/release/prune,
// and the status recorder keeps the first final status.
func TestLimiterRunningWeightAndRecorder(t *testing.T) {
	l := NewLimiter(10, time.Minute, "blocked", false)
	slotA, ok := l.reserveWeighted("198.51.100.1", 6)
	if !ok {
		t.Fatal("reserve A denied")
	}
	if _, ok := l.reserveWeighted("198.51.100.1", 5); ok {
		t.Fatal("over-weight reserve admitted")
	}
	slotB, ok := l.reserveWeighted("198.51.100.1", 4)
	if !ok {
		t.Fatal("reserve B denied")
	}
	l.release("198.51.100.1", slotA)
	if _, ok := l.reserveWeighted("198.51.100.1", 6); !ok {
		t.Fatal("reserve after release denied; running weight drifted")
	}
	l.release("198.51.100.1", slotB)
	l.mu.Lock()
	bucket := l.hits["198.51.100.1"]
	l.mu.Unlock()
	if bucket == nil || bucket.weight != 6 || len(bucket.hits) != 1 {
		t.Fatalf("bucket = %+v, want one hit of weight 6", bucket)
	}

	// Expiry prunes weight too.
	l2 := NewLimiter(1, time.Nanosecond, "blocked", false)
	if _, ok := l2.reserve("198.51.100.2"); !ok {
		t.Fatal("first reserve denied")
	}
	time.Sleep(2 * time.Millisecond)
	if _, ok := l2.reserve("198.51.100.2"); !ok {
		t.Fatal("reserve after window expiry denied; prune weight drifted")
	}

	// First final status wins; 1xx does not decide.
	rec := &statusRecorder{ResponseWriter: httptest.NewRecorder(), code: http.StatusOK}
	rec.WriteHeader(http.StatusEarlyHints)
	rec.WriteHeader(http.StatusNotFound)
	rec.WriteHeader(http.StatusOK)
	if rec.code != http.StatusNotFound {
		t.Fatalf("recorder code = %d, want 404", rec.code)
	}
}

// Wrap stamps the client identity once; downstream ClientIP reads
// the stamp, and the identity matches the live resolver.
func TestWrapStampsClientIP(t *testing.T) {
	cfg := round13Config(t)
	var seen string
	handler := New(cfg).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = ClientIP(r)
		w.WriteHeader(http.StatusOK)
	}))
	req := round13Request("GET", "/api/files", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.23")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if seen != "198.51.100.23" {
		t.Fatalf("stamped ClientIP = %q, want 198.51.100.23", seen)
	}
	// Non-loopback peer: forwarded header ignored, stamp or not.
	req = round13Request("GET", "/api/files", nil)
	req.RemoteAddr = "203.0.113.9:5555"
	req.Header.Set("X-Forwarded-For", "198.51.100.23")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if seen != "203.0.113.9" {
		t.Fatalf("stamped ClientIP (remote peer) = %q, want 203.0.113.9", seen)
	}
	// IPv4-mapped IPv6 peer canonicalises to the dotted quad.
	req = round13Request("GET", "/api/files", nil)
	req.RemoteAddr = "[::ffff:203.0.113.9]:5555"
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if seen != "203.0.113.9" {
		t.Fatalf("stamped ClientIP (4in6 peer) = %q, want 203.0.113.9", seen)
	}
}
