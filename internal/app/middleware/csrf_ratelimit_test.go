package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
)

// CSRF: cookie-auth mutating requests from a foreign origin / cross-site
// fetch metadata are blocked; same-origin, Bearer, and safe methods pass.
func TestCSRFCookieAuthMutating(t *testing.T) {
	t.Setenv("APP_DOMAIN", "vault.test")
	t.Setenv("PORT", "3098")
	// api origin is trusted here because it is the configured
	// backend; unconfigured api trust is denied (middleware_test).
	t.Setenv("BACKEND_URL", "https://api.vault.test")
	cfg := testConfig(t)
	handler := New(cfg).Wrap(okHandler())
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}

	serve := func(method string, mutate func(*http.Request)) int {
		req := httptest.NewRequest(method, "/api/folder", nil)
		req.Host = "vault.test"
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.AddCookie(&http.Cookie{Name: SecureSessionCookieName, Value: token})
		if mutate != nil {
			mutate(req)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	cases := []struct {
		name   string
		method string
		mutate func(*http.Request)
		want   int
	}{
		{"foreign origin form post", "POST", func(r *http.Request) {
			r.Header.Set("Origin", "https://evil.com")
		}, http.StatusForbidden},
		{"sibling subdomain origin", "POST", func(r *http.Request) {
			r.Header.Set("Origin", "https://evil.vault.test")
		}, http.StatusForbidden},
		{"null origin", "POST", func(r *http.Request) {
			r.Header.Set("Origin", "null")
		}, http.StatusForbidden},
		{"same origin", "POST", func(r *http.Request) {
			r.Header.Set("Origin", "https://vault.test")
		}, http.StatusOK},
		{"allowlisted api origin", "DELETE", func(r *http.Request) {
			r.Header.Set("Origin", "https://api.vault.test")
		}, http.StatusOK},
		{"sec-fetch cross-site, no origin", "POST", func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}, http.StatusForbidden},
		{"sec-fetch same-site (subdomain), no origin", "POST", func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Site", "same-site")
		}, http.StatusForbidden},
		{"sec-fetch same-origin", "POST", func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Site", "same-origin")
		}, http.StatusOK},
		{"foreign referer fallback", "POST", func(r *http.Request) {
			r.Header.Set("Referer", "https://evil.com/form")
		}, http.StatusForbidden},
		{"no provenance headers (api client)", "POST", nil, http.StatusOK},
		{"safe method foreign origin", "GET", func(r *http.Request) {
			r.Header.Set("Origin", "https://evil.com")
		}, http.StatusOK},
	}
	for _, c := range cases {
		if got := serve(c.method, c.mutate); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}

	// Bearer auth is not ambient: foreign Origin does not block it.
	req := httptest.NewRequest("POST", "/api/folder", nil)
	req.Host = "vault.test"
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Origin", "https://evil.com")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("bearer foreign origin: got %d, want 200", rec.Code)
	}

	// No cookie at all: CSRF check does not apply (auth will 401 later).
	req = httptest.NewRequest("POST", "/api/auth/login", nil)
	req.Host = "vault.test"
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Origin", "https://evil.com")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("no cookie: got %d, want 200 (handler reached)", rec.Code)
	}
}

// __Host- cookie is preferred over a planted plain cookie; plain is the
// HTTP fallback.
func TestSessionCookieHostPrefixPreference(t *testing.T) {
	cfg := testConfig(t)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	handler := RequireAuth(cfg)(okHandler())
	serve := func(cookies ...*http.Cookie) int {
		req := httptest.NewRequest("GET", "/api/files", nil)
		// Plain-HTTP loopback: the only context where the plain
		// fallback name is accepted (secure requests require
		// __Host-; see CookieValue).
		req.Host = "localhost:3098"
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := serve(&http.Cookie{Name: SecureSessionCookieName, Value: token}); code != http.StatusOK {
		t.Errorf("__Host- cookie: got %d, want 200", code)
	}
	if code := serve(&http.Cookie{Name: SessionCookieName, Value: token}); code != http.StatusOK {
		t.Errorf("plain fallback cookie: got %d, want 200", code)
	}
	// Planted plain cookie must not shadow the host-locked one: invalid
	// __Host- + valid plain is rejected, not fallen through.
	if code := serve(
		&http.Cookie{Name: SessionCookieName, Value: token},
		&http.Cookie{Name: SecureSessionCookieName, Value: "garbage"},
	); code != http.StatusUnauthorized {
		t.Errorf("planted plain shadowing __Host-: got %d, want 401", code)
	}
	if got := SessionCookieNameFor(true); got != SecureSessionCookieName {
		t.Errorf("SessionCookieNameFor(true) = %q", got)
	}
	if got := SessionCookieNameFor(false); got != SessionCookieName {
		t.Errorf("SessionCookieNameFor(false) = %q", got)
	}
}

// X-Forwarded-Proto: only the last entry (appended by the loopback proxy)
// is trusted; a client-spoofed leading "https" must not count.
func TestSecureRequestXFPTrustsLastEntry(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "localhost:3098" // loopback host: no forced Secure
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("X-Forwarded-Proto", "https, http")
	if IsSecureRequest(req) {
		t.Fatal("spoofed leading https with proxy-appended http must not be secure")
	}
	req.Header.Set("X-Forwarded-Proto", "http, https")
	if !IsSecureRequest(req) {
		t.Fatal("proxy-appended https must be secure")
	}
	req.Header.Set("X-Forwarded-Proto", "https")
	if !IsSecureRequest(req) {
		t.Fatal("single https must be secure")
	}
}

// Weighted download bucket: range seeks cost 1, full downloads cost 10.
func TestLimiterWeightedDownloadCost(t *testing.T) {
	limiter := NewLimiter(20, time.Minute, "blocked", false)
	handler := limiter.WrapWeighted(okHandler(), DownloadCost)
	serve := func(rangeHeader string) int {
		req := httptest.NewRequest("GET", "/api/download/file1", nil)
		req.RemoteAddr = "203.0.113.7:1234"
		if rangeHeader != "" {
			req.Header.Set("Range", rangeHeader)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	// Two full downloads exhaust 20.
	for i := 0; i < 2; i++ {
		if code := serve(""); code != http.StatusOK {
			t.Fatalf("full download %d: got %d", i, code)
		}
	}
	if code := serve("bytes=0-99"); code != http.StatusTooManyRequests {
		t.Fatalf("range after budget exhausted: got %d, want 429", code)
	}

	// Fresh bucket: 20 range seeks fit where 2 full downloads did.
	limiter2 := NewLimiter(20, time.Minute, "blocked", false)
	handler = limiter2.WrapWeighted(okHandler(), DownloadCost)
	for i := 0; i < 20; i++ {
		if code := serve("bytes=0-99"); code != http.StatusOK {
			t.Fatalf("range seek %d: got %d, want 200", i, code)
		}
	}
	if code := serve("bytes=0-99"); code != http.StatusTooManyRequests {
		t.Fatalf("21st range seek: got %d, want 429", code)
	}
}

// Amortized GC: many expired buckets are reclaimed over successive calls,
// each call doing bounded work (queue head advances by at most the budget).
func TestLimiterAmortizedGC(t *testing.T) {
	limiter := NewLimiter(100, time.Minute, "blocked", false)
	// Seed 500 expired buckets directly.
	limiter.mu.Lock()
	old := time.Now().Add(-2 * time.Minute)
	for i := 0; i < 500; i++ {
		key := "198.51.100." + itoa(i)
		limiter.hits[key] = &limiterBucket{hits: []limiterHit{{at: old, weight: 1}}, weight: 1}
		limiter.gcQueue = append(limiter.gcQueue, key)
	}
	limiter.mu.Unlock()

	if !limiter.allow("203.0.113.1", 1) {
		t.Fatal("allow should succeed")
	}
	limiter.mu.Lock()
	remaining := len(limiter.hits)
	head := limiter.gcHead
	limiter.mu.Unlock()
	if head > gcBudgetPerCall {
		t.Fatalf("one call processed %d queued buckets, budget is %d", head, gcBudgetPerCall)
	}
	if remaining >= 500 {
		t.Fatalf("expired buckets not being reclaimed: %d remain", remaining)
	}
	// Enough calls eventually reclaim all expired buckets.
	for i := 0; i < 20; i++ {
		limiter.allow("203.0.113.1", 1)
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if len(limiter.hits) != 1 {
		t.Fatalf("after amortized GC: %d buckets, want 1 (the live caller)", len(limiter.hits))
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
