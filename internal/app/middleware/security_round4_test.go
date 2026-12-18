package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Round 4 low: CF trust is per-router. Two routers with opposite
// trust settings in one process must not affect each other (the
// old process-global gate was last-writer-wins).
func TestCFTrustPerRouter(t *testing.T) {
	trusting := New(testConfig(t))
	trusting.trustCF = true
	plain := New(testConfig(t))
	plain.trustCF = false
	mkReq := func() *http.Request {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = "127.0.0.1:3098"
		req.RemoteAddr = "127.0.0.1:5555"
		req.Header.Set("CF-Connecting-IP", "198.51.100.7")
		req.Header.Set("X-Forwarded-For", "203.0.113.2")
		req.Header.Set("X-Real-IP", "192.0.2.9")
		return req
	}
	seen := map[string]string{}
	handler := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen[name] = ClientIP(r)
			if got := r.Header.Get("X-Real-IP"); got != "" {
				t.Errorf("%s: X-Real-IP = %q downstream, want stripped even from loopback", name, got)
			}
		})
	}
	rec := httptest.NewRecorder()
	trusting.Wrap(handler("trusting")).ServeHTTP(rec, mkReq())
	if seen["trusting"] == "" {
		t.Fatalf("handler not reached: %d (%s)", rec.Code, rec.Body.String())
	}
	plain.Wrap(handler("plain")).ServeHTTP(httptest.NewRecorder(), mkReq())
	// Re-run trusting after plain: no last-writer-wins flip.
	trusting.Wrap(handler("trusting2")).ServeHTTP(httptest.NewRecorder(), mkReq())
	if seen["trusting"] != "198.51.100.7" || seen["trusting2"] != "198.51.100.7" {
		t.Errorf("trusting router ClientIP = %q/%q, want CF 198.51.100.7", seen["trusting"], seen["trusting2"])
	}
	if seen["plain"] != "203.0.113.2" {
		t.Errorf("plain router ClientIP = %q, want XFF 203.0.113.2", seen["plain"])
	}
}
