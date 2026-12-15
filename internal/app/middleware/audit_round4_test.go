package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Round 4 #7: strict Host parse. A bracketed host may be followed
// only by nothing or ":<valid port>"; unbracketed hosts get at most
// one valid-port suffix. "[::1]evil" must not collapse to loopback.
func TestHostOnlyStrictParse(t *testing.T) {
	good := map[string]string{
		"example.com":         "example.com",
		"Example.COM.":        "example.com",
		"example.com:8443":    "example.com",
		"example.com:080":     "example.com",
		"localhost:3098":      "localhost",
		"127.0.0.1:3098":      "127.0.0.1",
		"[::1]":               "[::1]",
		"[::1]:3098":          "[::1]",
		"[2001:DB8::1]:443":   "[2001:db8::1]",
		"[fe80::1%25eth0]:80": "[fe80::1%25eth0]",
		"":                    "",
	}
	for in, want := range good {
		if got := HostOnly(in); got != want {
			t.Errorf("HostOnly(%q) = %q, want %q", in, got, want)
		}
	}
	// Invalid spellings must never equal a loopback name or an
	// app-domain host.
	bad := []string{
		"[::1]evil", "[::1].example.com", "[::1]:", "[::1]:0",
		"[::1]:99999", "[::1]:bad", "[::1", "[]:80",
		"example.com:", "example.com:0", "example.com:99999",
		"example.com:bad", "example.com:80:80", "a:b:c",
		"::1", "example.com]", "[example.com]", "[127.0.0.1]",
		"[127.0.0.1]:3098", "[localhost]:3098",
	}
	for _, in := range bad {
		got := HostOnly(in)
		if IsLoopbackHost(got) {
			t.Errorf("HostOnly(%q) = %q, treated as loopback", in, got)
		}
		if got == "example.com" || got == "[::1]" || got == "localhost" {
			t.Errorf("HostOnly(%q) = %q, collapsed to a trusted host", in, got)
		}
	}
	// End-to-end host check: bracket-suffix spoofs are forbidden,
	// legitimate loopback/app hosts still pass.
	cfg := testConfig(t)
	handler := New(cfg).Wrap(okHandler())
	for host, want := range map[string]int{
		"[::1]:3098":         http.StatusOK,
		"[::1]evil":          http.StatusForbidden,
		"[::1]:99999":        http.StatusForbidden,
		"example.com:bad":    http.StatusForbidden,
		"example.com:":       http.StatusForbidden,
		"localhost.evil:bad": http.StatusForbidden,
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = host
		req.RemoteAddr = "127.0.0.1:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("host %q: got %d, want %d", host, rec.Code, want)
		}
	}
}
