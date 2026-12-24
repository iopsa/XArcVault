package middleware

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
)

// Round 14: slow-body guard no-write return, WriteTo completion,
// origin port normalisation, bucket-key derivation, download-auth
// candidate dedup.

// A handler that returns without writing anything while the body
// is unfinished must still announce Connection: close on the
// implicit 200; a finished body keeps the implicit 200 untouched.
func TestSlowBodyGuardNoWriteReturn(t *testing.T) {
	cfg := round13Config(t)
	noWrite := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	readAllNoWrite := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	})
	chunked := func() *http.Request {
		r := round13Request("POST", "/api/auth/login", strings.NewReader("hello"))
		r.ContentLength = -1
		return r
	}
	cases := []struct {
		name    string
		handler http.Handler
		req     func() *http.Request
		want    string
	}{
		{"declared unread no write", New(cfg).Wrap(noWrite),
			func() *http.Request { return round13Request("POST", "/api/auth/login", strings.NewReader("hello")) }, "close"},
		{"chunked unread no write", New(cfg).Wrap(noWrite), chunked, "close"},
		{"declared read no write", New(cfg).Wrap(readAllNoWrite),
			func() *http.Request { return round13Request("POST", "/api/auth/login", strings.NewReader("hello")) }, ""},
		{"chunked read no write", New(cfg).Wrap(readAllNoWrite), chunked, ""},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		c.handler.ServeHTTP(rec, c.req())
		if got := rec.Header().Get("Connection"); got != c.want {
			t.Errorf("%s: Connection = %q, want %q (status %d)", c.name, got, c.want, rec.Code)
		}
		if c.want == "close" && rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want explicit 200 carrying the header", c.name, rec.Code)
		}
	}

	// Only an informational response, then return with the body
	// unread: same implicit-200 announcement.
	info := New(cfg).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
	}))
	rec := httptest.NewRecorder()
	info.ServeHTTP(rec, round13Request("POST", "/api/auth/login", strings.NewReader("hello")))
	// (The recorder keeps 103 as its Code; on the wire the
	// guard's explicit 200 follows the informational response.)
	if rec.Header().Get("Connection") != "close" {
		t.Errorf("103 then no write: Connection=%q, want close",
			rec.Header().Get("Connection"))
	}
}

type writerToBody struct {
	n   int64
	err error
}

func (b *writerToBody) Read(p []byte) (int, error) { return 0, io.EOF }
func (b *writerToBody) Close() error               { return nil }
func (b *writerToBody) WriteTo(w io.Writer) (int64, error) {
	if b.n > 0 {
		_, _ = w.Write(make([]byte, b.n))
	}
	return b.n, b.err
}

// WriteTo success is EOF: a fully copied chunked body is done
// (keep-alive), while a WriteTo error mid-body is not.
func TestSlowBodyGuardWriteToCompletion(t *testing.T) {
	// Chunked body copied via the underlying WriterTo fast path.
	g := &bodyGuard{declared: -1}
	tb := &trackedBody{rc: &writerToBody{n: 5}, g: g}
	if _, err := io.Copy(io.Discard, tb); err != nil {
		t.Fatal(err)
	}
	if !g.done.Load() {
		t.Fatal("chunked WriteTo success did not mark body done")
	}

	// Writer failure mid-body: not done, connection must close.
	g = &bodyGuard{declared: -1}
	tb = &trackedBody{rc: &writerToBody{n: 3, err: errors.New("disk full")}, g: g}
	if _, err := io.Copy(io.Discard, tb); err == nil {
		t.Fatal("want WriteTo error")
	}
	if g.done.Load() {
		t.Fatal("WriteTo error marked unfinished body done")
	}

	// End to end: chunked upload fully copied, then 200 keeps
	// keep-alive.
	cfg := round13Config(t)
	handler := New(cfg).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	req := round13Request("POST", "/api/upload", strings.NewReader("hello"))
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if got := rec.Header().Get("Connection"); got != "" {
		t.Errorf("chunked body copied to EOF: Connection = %q, want keep-alive", got)
	}
}

// Leading-zero ports are the same origin numerically; empty,
// zero and out-of-range ports never match.
func TestOriginAllowedLeadingZeroPort(t *testing.T) {
	cfg := round13Config(t) // APP_DOMAIN=vault.test
	m := New(cfg)
	cases := []struct {
		origin, host string
		want         bool
	}{
		{"https://panel.vault.test:0443", "panel.vault.test", true},
		{"https://panel.vault.test:0443", "panel.vault.test:443", true},
		{"https://panel.vault.test", "panel.vault.test:0443", true},
		{"https://panel.vault.test:08443", "panel.vault.test:8443", true},
		{"https://panel.vault.test:8443", "panel.vault.test:08443", true},
		{"https://panel.vault.test:0443", "panel.vault.test:8443", false},
		{"https://panel.vault.test:0", "panel.vault.test:0", false},
		{"https://panel.vault.test:65536", "panel.vault.test:65536", false},
		{"https://panel.vault.test:", "panel.vault.test", false},
		{"https://panel.vault.test", "panel.vault.test:", false},
		{"https://panel.vault.test:443", "panel.vault.test", true},
	}
	for _, c := range cases {
		req := httptest.NewRequest("POST", "/api/folder", nil)
		req.Host = c.host
		req.RemoteAddr = "127.0.0.1:1234"
		if got := m.originAllowed(req, c.origin); got != c.want {
			t.Errorf("origin %s host %s: originAllowed=%v, want %v", c.origin, c.host, got, c.want)
		}
	}
}

// Bucket-key semantics are unchanged by the stamp/fast path:
// IPv6 /64, IPv4 and unparseable as themselves, mapped and
// zoned as themselves.
func TestClientBucketKeyRound14(t *testing.T) {
	cases := map[string]string{
		"198.51.100.23":        "198.51.100.23",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2::1":      "2001:db8:1:2::/64",
		"::ffff:198.51.100.23": "::ffff:198.51.100.23",
		"fe80::1%eth0":         "fe80::1%eth0",
		"not-an-ip":            "not-an-ip",
		"":                     "",
	}
	for ip, want := range cases {
		if got := clientBucketKey(ip); got != want {
			t.Errorf("clientBucketKey(%q) = %q, want %q", ip, got, want)
		}
	}

	// The stamp derives the same key bucketKeyFor returns, and
	// IPv6 rotation inside one /64 shares one limiter bucket.
	req := benchRequest(http.MethodGet, "/api/files", nil)
	req.RemoteAddr = "[2001:db8:1:2:3:4:5:6]:1234"
	stamped := stampRequest(req, false)
	if got := bucketKeyFor(stamped); got != "2001:db8:1:2::/64" {
		t.Errorf("stamped bucketKeyFor = %q, want 2001:db8:1:2::/64", got)
	}

	limiter := NewLimiter(1, time.Minute, "blocked", false)
	handler := limiter.Wrap(okHandler())
	serve := func(remote string) int {
		r := benchRequest(http.MethodGet, "/api/files", nil)
		r.RemoteAddr = remote
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		return rec.Code
	}
	if code := serve("[2001:db8:1:2::1]:1234"); code != http.StatusOK {
		t.Fatalf("first IPv6: %d, want 200", code)
	}
	if code := serve("[2001:db8:1:2:ffff::9]:1234"); code != http.StatusTooManyRequests {
		t.Fatalf("rotated IPv6 same /64: %d, want 429", code)
	}
	if code := serve("[2001:db8:1:3::1]:1234"); code != http.StatusOK {
		t.Fatalf("different /64: %d, want 200", code)
	}
}

// Duplicate download-auth candidates (same token as Bearer,
// cookie and ?ticket=) still authenticate once and pass; a
// duplicated invalid token still fails.
func TestDownloadAuthDuplicateCandidates(t *testing.T) {
	cfg := round13Config(t)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	handler := RequireDownloadAuth(cfg)(okHandler())
	serve := func(bearer, cookie, ticket string) int {
		req := round13Request("GET", "/api/download/file1", nil)
		req.SetPathValue("file_id", "file1")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
		}
		if ticket != "" {
			req.URL.RawQuery = "ticket=" + ticket
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := serve(token, token, token); code != http.StatusOK {
		t.Errorf("duplicated admin token: %d, want 200", code)
	}
	if code := serve("bogus", "bogus", "bogus"); code != http.StatusUnauthorized {
		t.Errorf("duplicated bogus token: %d, want 401", code)
	}
	if code := serve("", "", boundTicket(t, cfg, "file1")); code != http.StatusOK {
		t.Errorf("ticket only: %d, want 200", code)
	}
}

// Download-auth hot path with the same token in all three
// candidate slots (dedup path); the candidate set is a fixed
// array now, no slice/map allocation per request.
func BenchmarkRequireDownloadAuthDuplicate(b *testing.B) {
	cfg := benchConfig(b)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		b.Fatal(err)
	}
	handler := RequireDownloadAuth(cfg)(okHandler())
	req := benchRequest(http.MethodGet, "/api/download/file1", nil)
	req.SetPathValue("file_id", "file1")
	req.Header.Set("Authorization", "Bearer "+token)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	req.URL.RawQuery = "ticket=" + token
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		benchSink += rec.Code
	}
}

// IPv6 limiter wrap, unstamped (bucket derived once per wrap)
// vs stamped by Wrap (derived once per request, shared by every
// limiter the request crosses).
func BenchmarkLimiterWrapIPv6(b *testing.B) {
	limiter := NewLimiter(1<<30, time.Minute, "blocked", true)
	handler := limiter.Wrap(okHandler())
	req := benchRequest(http.MethodGet, "/api/files", nil)
	req.RemoteAddr = "[2001:db8:1:2:3:4:5:6]:1234"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		benchSink += rec.Code
	}
}

func BenchmarkLimiterWrapIPv6Stamped(b *testing.B) {
	limiter := NewLimiter(1<<30, time.Minute, "blocked", true)
	handler := limiter.Wrap(okHandler())
	req := benchRequest(http.MethodGet, "/api/files", nil)
	req.RemoteAddr = "[2001:db8:1:2:3:4:5:6]:1234"
	req = stampRequest(req, false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		benchSink += rec.Code
	}
}
