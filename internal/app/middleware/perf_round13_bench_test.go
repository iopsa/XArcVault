package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/config"
)

// Round 13 performance benchmarks: the per-request middleware chain
// (Wrap), the slow-body guard's body path, the rate-limiter hot path
// and ClientIP. Run with -benchmem; the numbers are the regression
// guard for the CSP/origins cache and the no-body fast path.

func benchConfig(b *testing.B) *config.Config {
	b.Helper()
	dir := b.TempDir()
	b.Setenv("BASE_DIR", dir)
	b.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	b.Setenv("APP_DOMAIN", "vault.test")
	b.Setenv("BACKEND_URL", "https://api.vault.test")
	path := filepath.Join(dir, "oauth_config.json")
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"abc","admin_password_hash":"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		b.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		b.Fatal(err)
	}
	return cfg
}

func benchRequest(method, path string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, path, body)
	req.Host = "vault.test"
	req.RemoteAddr = "127.0.0.1:1234"
	return req
}

var benchSink int

func BenchmarkWrapGetNoBody(b *testing.B) {
	cfg := benchConfig(b)
	handler := New(cfg).Wrap(okHandler())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, benchRequest(http.MethodGet, "/api/files", nil))
		benchSink += rec.Code
	}
}

func BenchmarkWrapGetOrigin(b *testing.B) {
	cfg := benchConfig(b)
	handler := New(cfg).Wrap(okHandler())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := benchRequest(http.MethodGet, "/api/files", nil)
		req.Header.Set("Origin", "https://vault.test")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		benchSink += rec.Code
	}
}

func BenchmarkWrapPostBodyRead(b *testing.B) {
	cfg := benchConfig(b)
	handler := New(cfg).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, benchRequest(http.MethodPost, "/api/auth/login",
			strings.NewReader(`{"password":"x"}`)))
		benchSink += rec.Code
	}
}

func BenchmarkLimiterWrapCountEvery(b *testing.B) {
	// Nanosecond window: hits expire between iterations, so the
	// bucket stays at steady-state size instead of growing with b.N.
	limiter := NewLimiter(1<<30, time.Nanosecond, "blocked", false)
	handler := limiter.Wrap(okHandler())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, benchRequest(http.MethodGet, "/api/files", nil))
		benchSink += rec.Code
	}
}

func BenchmarkLimiterWrapFailuresOnly(b *testing.B) {
	limiter := NewLimiter(1<<30, time.Minute, "blocked", true)
	handler := limiter.Wrap(okHandler())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, benchRequest(http.MethodGet, "/api/files", nil))
		benchSink += rec.Code
	}
}

// Steady state near the write bucket's cap: reserve+release against
// a bucket already holding ~200 live hits (bucket scan
// territory).
func BenchmarkLimiterReserveFullBucket(b *testing.B) {
	limiter := NewLimiter(240, time.Minute, "blocked", false)
	for i := 0; i < 200; i++ {
		if _, ok := limiter.reserve("198.51.100.23"); !ok {
			b.Fatal("prefill denied")
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		slot, ok := limiter.reserve("198.51.100.23")
		if !ok {
			b.Fatal("reserve denied")
		}
		limiter.release("198.51.100.23", slot)
	}
}

func BenchmarkClientIPForwarded(b *testing.B) {
	req := benchRequest(http.MethodGet, "/api/files", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.23")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSink += len(ClientIP(req))
	}
}
