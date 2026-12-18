package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Unified ClientIP resolver: CF-Connecting-IP first (only with
// TRUST_CF_CONNECTING_IP enabled, as here), then exactly the
// rightmost X-Forwarded-For entry, honoured only from a loopback
// peer, multi-line headers joined, no leftward scan.
func TestClientIPResolver(t *testing.T) {
	SetTrustCFConnectingIP(true)
	defer SetTrustCFConnectingIP(false)
	cases := []struct {
		name   string
		peer   string
		header map[string][]string
		want   string
	}{
		{"direct peer", "203.0.113.9:5555", nil, "203.0.113.9"},
		{"cf from loopback", "127.0.0.1:5555",
			map[string][]string{"Cf-Connecting-Ip": {"198.51.100.7"}}, "198.51.100.7"},
		{"cf beats xff", "127.0.0.1:5555",
			map[string][]string{
				"Cf-Connecting-Ip": {"198.51.100.7"},
				"X-Forwarded-For":  {"203.0.113.1"},
			}, "198.51.100.7"},
		{"cf spoofed from remote peer", "203.0.113.9:5555",
			map[string][]string{"Cf-Connecting-Ip": {"198.51.100.7"}}, "203.0.113.9"},
		{"xff spoofed from remote peer", "203.0.113.9:5555",
			map[string][]string{"X-Forwarded-For": {"198.51.100.7"}}, "203.0.113.9"},
		{"rightmost xff only", "127.0.0.1:5555",
			map[string][]string{"X-Forwarded-For": {"198.51.100.1, 203.0.113.2"}}, "203.0.113.2"},
		{"rightmost xff invalid falls back to peer", "127.0.0.1:5555",
			map[string][]string{"X-Forwarded-For": {"198.51.100.1, garbage"}}, "127.0.0.1"},
		{"rightmost xff loopback falls back to peer", "127.0.0.1:5555",
			map[string][]string{"X-Forwarded-For": {"198.51.100.1, ::1"}}, "127.0.0.1"},
		{"rightmost xff unspecified falls back to peer", "127.0.0.1:5555",
			map[string][]string{"X-Forwarded-For": {"198.51.100.1, 0.0.0.0"}}, "127.0.0.1"},
		{"multi-line xff joined in order", "127.0.0.1:5555",
			map[string][]string{"X-Forwarded-For": {"198.51.100.1", "203.0.113.2, 192.0.2.3"}}, "192.0.2.3"},
		{"invalid cf falls through to xff", "127.0.0.1:5555",
			map[string][]string{
				"Cf-Connecting-Ip": {"not-an-ip"},
				"X-Forwarded-For":  {"203.0.113.2"},
			}, "203.0.113.2"},
		{"loopback cf falls through to xff", "127.0.0.1:5555",
			map[string][]string{
				"Cf-Connecting-Ip": {"127.0.0.1"},
				"X-Forwarded-For":  {"203.0.113.2"},
			}, "203.0.113.2"},
		{"ipv6 client canonicalised", "[::1]:5555",
			map[string][]string{"X-Forwarded-For": {"2001:0DB8:0000:0000:0000:0000:0000:0001"}}, "2001:db8::1"},
		{"ipv4-mapped collapses", "127.0.0.1:5555",
			map[string][]string{"X-Forwarded-For": {"::ffff:203.0.113.5"}}, "203.0.113.5"},
		{"no forwarded headers via proxy", "127.0.0.1:5555", nil, "127.0.0.1"},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = c.peer
		for name, values := range c.header {
			for _, v := range values {
				req.Header.Add(name, v)
			}
		}
		if got := ClientIP(req); got != c.want {
			t.Errorf("%s: ClientIP = %q, want %q", c.name, got, c.want)
		}
	}
}

// Forwarded headers from a non-loopback peer are stripped before
// any downstream consumer sees them. From loopback the consumed
// headers (CF with router trust on, XFF, X-Forwarded-Proto) pass;
// the unconsumed ones (X-Forwarded-Host, X-Real-IP, Forwarded)
// are stripped from every peer.
func TestStripUntrustedForwardedHeaders(t *testing.T) {
	names := []string{"CF-Connecting-IP", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Real-IP", "Forwarded"}
	unconsumed := map[string]bool{"X-Forwarded-Host": true, "X-Real-IP": true, "Forwarded": true}
	var seen http.Header
	handler := (&M{trustCF: true}).stripUntrustedForwarded(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
	}))
	for peer, loopback := range map[string]bool{
		"203.0.113.9:5555": false,
		"127.0.0.1:5555":   true,
		"[::1]:5555":       true,
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = peer
		for _, name := range names {
			req.Header.Set(name, "198.51.100.1")
		}
		handler.ServeHTTP(httptest.NewRecorder(), req)
		for _, name := range names {
			wantStripped := !loopback || unconsumed[name]
			if got := seen.Get(name); wantStripped && got != "" {
				t.Errorf("peer %s: %s = %q, want stripped", peer, name, got)
			} else if !wantStripped && got == "" {
				t.Errorf("peer %s: %s stripped, want kept", peer, name)
			}
		}
	}
}

// api.<domain>[:8065] is credentialed only when actually configured
// as BACKEND_URL/AUTH_URL.
func TestAPITrustOnlyWhenConfigured(t *testing.T) {
	serve := func(handler http.Handler, origin string) string {
		req := httptest.NewRequest("GET", "/api/files", nil)
		req.Host = "vault.test"
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Header().Get("Access-Control-Allow-Origin")
	}

	t.Setenv("APP_DOMAIN", "vault.test")
	t.Setenv("PORT", "3098")
	unconfigured := New(testConfig(t)).Wrap(okHandler())
	for _, origin := range []string{"https://api.vault.test", "https://api.vault.test:8065"} {
		if got := serve(unconfigured, origin); got != "" {
			t.Errorf("unconfigured %s: ACAO=%q, want denied", origin, got)
		}
	}

	t.Setenv("BACKEND_URL", "https://api.vault.test:8065")
	configured := New(testConfig(t)).Wrap(okHandler())
	if got := serve(configured, "https://api.vault.test:8065"); got != "https://api.vault.test:8065" {
		t.Errorf("configured api:8065: ACAO=%q, want allowed", got)
	}
	if got := serve(configured, "https://api.vault.test"); got != "" {
		t.Errorf("api without configured port: ACAO=%q, want denied", got)
	}
}

// originAllowed must not accept scheme://<Host header> for a foreign
// Host (attacker-controlled tautology), while same-origin on an
// app-domain host still passes for CSRF.
func TestOriginAllowedNoHostTautology(t *testing.T) {
	t.Setenv("APP_DOMAIN", "vault.test")
	t.Setenv("PORT", "3098")
	m := New(testConfig(t))
	cases := []struct {
		origin, host string
		want         bool
	}{
		{"https://evil.com", "evil.com", false},
		{"https://evil.vault.test.evil.com", "evil.vault.test.evil.com", false},
		{"http://vault.test", "vault.test", false},             // app host must be https
		{"https://panel.vault.test", "panel.vault.test", true}, // same-origin subdomain panel
		{"https://panel.vault.test", "panel.vault.test:443", true},
		{"https://panel.vault.test:8443", "panel.vault.test:8443", true},
		{"https://panel.vault.test", "vault.test", false},  // sibling, not same host
		{"https://vault.test", "vault.test", true},         // apex allowlisted
		{"http://localhost:9999", "localhost:9999", false}, // other local port
		{"null", "vault.test", false},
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

// Secure is forced on a non-loopback app-domain Host regardless of
// X-Forwarded-Proto; loopback stays plain-HTTP capable.
func TestSecureForcedOnAppDomainHost(t *testing.T) {
	t.Setenv("APP_DOMAIN", "vault.test")
	t.Setenv("PORT", "3098")
	cfg := testConfig(t)
	handler := New(cfg).Wrap(okHandler())

	for _, host := range []string{"vault.test", "panel.vault.test", "api.vault.test"} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = host
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("X-Forwarded-Proto", "http") // downgrade attempt
		if !IsSecureRequest(req) || !IsSecureRequestFor(cfg, req) {
			t.Errorf("host %s with XFP http: want forced secure", host)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Header().Get("Strict-Transport-Security") == "" {
			t.Errorf("host %s: HSTS missing despite forced secure", host)
		}
	}

	// Loopback host, no proxy assertion: not secure.
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "localhost:3098"
	req.RemoteAddr = "127.0.0.1:1234"
	if IsSecureRequest(req) || IsSecureRequestFor(cfg, req) {
		t.Error("loopback plain HTTP must not be forced secure")
	}
	// Foreign host: config-exact variant does not force (host check
	// rejects it anyway); package variant forces any non-loopback.
	req.Host = "foreign.example"
	if IsSecureRequestFor(cfg, req) {
		t.Error("IsSecureRequestFor must not force secure for foreign host")
	}
}

// CORS preflight answers carry the security headers (chain order),
// and the tightened CSP / CORP / COEP / Permissions-Policy are set.
func TestPreflightCarriesSecurityHeadersAndCSP(t *testing.T) {
	t.Setenv("APP_DOMAIN", "vault.test")
	t.Setenv("PORT", "3098")
	t.Setenv("BACKEND_URL", "https://api.vault.test")
	handler := New(testConfig(t)).Wrap(okHandler())

	req := httptest.NewRequest("OPTIONS", "/api/files", nil)
	req.Host = "api.vault.test"
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Origin", "https://vault.test")
	req.Header.Set("Access-Control-Request-Method", "GET")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight: got %d, want 204", rec.Code)
	}
	h := rec.Header()
	for name, want := range map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cross-Origin-Embedder-Policy": "credentialless",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Access-Control-Allow-Origin":  "https://vault.test",
	} {
		if got := h.Get(name); got != want {
			t.Errorf("preflight %s = %q, want %q", name, got, want)
		}
	}
	csp := h.Get("Content-Security-Policy")
	for _, want := range []string{
		"img-src 'self' data: blob: https://api.vault.test",
		"media-src 'self' blob: https://api.vault.test",
		"style-src 'self'",
		"frame-ancestors 'none'",
		"object-src 'none'",
	} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %s", want, csp)
		}
	}
	for _, banned := range []string{"https: ", "https:;", "'unsafe-inline'", "*."} {
		if strings.Contains(csp, banned) {
			t.Errorf("CSP must not contain %q: %s", banned, csp)
		}
	}
	pp := h.Get("Permissions-Policy")
	for _, want := range []string{"geolocation=()", "camera=()", "microphone=()", "payment=()", "usb=()", "clipboard-write=(self)", "fullscreen=(self)"} {
		if !strings.Contains(pp, want) {
			t.Errorf("Permissions-Policy missing %q: %s", want, pp)
		}
	}
}

// IPv6 clients bucket by /64: rotating inside one prefix shares the
// budget, a different prefix does not.
func TestLimiterIPv6BucketBy64(t *testing.T) {
	limiter := NewLimiter(2, time.Minute, "blocked", false)
	handler := limiter.Wrap(okHandler())
	serve := func(peer string) int {
		req := httptest.NewRequest("GET", "/api/files", nil)
		req.RemoteAddr = peer
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := serve("[2001:db8:1:2::1]:1234"); code != http.StatusOK {
		t.Fatalf("first: %d", code)
	}
	if code := serve("[2001:db8:1:2:ffff::99]:1234"); code != http.StatusOK {
		t.Fatalf("same /64 second: %d", code)
	}
	if code := serve("[2001:db8:1:2::3]:1234"); code != http.StatusTooManyRequests {
		t.Fatalf("same /64 third: got %d, want 429", code)
	}
	if code := serve("[2001:db8:1:3::1]:1234"); code != http.StatusOK {
		t.Fatalf("different /64: got %d, want 200", code)
	}
}

// GC queue holds each key at most once even across delete/recreate
// cycles that previously duplicated entries.
func TestLimiterGCQueueNoDuplicates(t *testing.T) {
	l := NewLimiter(100, time.Minute, "blocked", false)
	for i := 0; i < 20; i++ {
		slot, ok := l.reserve("192.0.2.1")
		if !ok {
			t.Fatal("reserve denied")
		}
		l.release("192.0.2.1", slot) // bucket deleted, queue entry stale
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	queued := 0
	for _, key := range l.gcQueue[l.gcHead:] {
		if key == "192.0.2.1" {
			queued++
		}
	}
	if queued != 1 {
		t.Fatalf("gcQueue holds %d entries for one key, want 1", queued)
	}
	if len(l.inQueue) != 1 {
		t.Fatalf("inQueue = %d entries, want 1", len(l.inQueue))
	}
}

// Flood limiter: successes are free, error floods (404/401) exhaust.
func TestFloodLimiterCountsErrorsOnly(t *testing.T) {
	handler := NewFloodLimiter().Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	serve := func(path string) int {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = "203.0.113.7:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 400; i++ {
		if code := serve("/style.css"); code != http.StatusOK {
			t.Fatalf("static success %d: got %d, want 200", i, code)
		}
	}
	blocked := false
	for i := 0; i < 400; i++ {
		if serve("/missing") == http.StatusTooManyRequests {
			blocked = true
			break
		}
	}
	if !blocked {
		t.Fatal("404 flood never rate limited")
	}
}
