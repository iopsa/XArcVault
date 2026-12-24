package middleware

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
)

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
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

// boundTicket mints a download ticket in the current shape:
// scope+fileId+sv+jti (legacy jti-less tickets are rejected).
func boundTicket(t *testing.T, cfg *config.Config, fileID string) string {
	t.Helper()
	enc := base64.RawURLEncoding
	header, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	claims, _ := json.Marshal(map[string]interface{}{
		"sub": "admin", "scope": "download", "fileId": fileID,
		"sv": cfg.SessionVersion(), "jti": "test-session-jti",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
	})
	signing := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	mac := hmac.New(sha256.New, []byte(cfg.SecretKey()))
	mac.Write([]byte(signing))
	return signing + "." + enc.EncodeToString(mac.Sum(nil))
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}

func TestRequireAuth(t *testing.T) {
	cfg := testConfig(t)
	handler := RequireAuth(cfg)(okHandler())

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/api/files", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: got %d, want 401", rec.Code)
	}

	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/files", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token: got %d, want 200", rec.Code)
	}

	req = httptest.NewRequest("GET", "/api/files", nil)
	req.Header.Set("Authorization", "Bearer not-a-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("garbage token: got %d, want 401", rec.Code)
	}
}

func TestRequireDownloadAuthTicketScope(t *testing.T) {
	cfg := testConfig(t)
	handler := RequireDownloadAuth(cfg)(okHandler())

	ticket := boundTicket(t, cfg, "file123")
	req := httptest.NewRequest("GET", "/api/download/file123?ticket="+ticket, nil)
	req.SetPathValue("file_id", "file123")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ticket for same file: got %d, want 200", rec.Code)
	}

	// A ticket minted for one file must not download another.
	req = httptest.NewRequest("GET", "/api/download/other456?ticket="+ticket, nil)
	req.SetPathValue("file_id", "other456")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("ticket for other file: got %d, want 401", rec.Code)
	}
}

func TestRequireAuthCookie(t *testing.T) {
	cfg := testConfig(t)
	handler := RequireAuth(cfg)(okHandler())
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/files", nil)
	// Plain-named cookie is the plain-HTTP loopback fallback; on a
	// secure app-domain request it is rejected (see CookieValue).
	req.Host = "localhost:3098"
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cookie session: got %d, want 200", rec.Code)
	}
	req = httptest.NewRequest("GET", "/api/files", nil)
	req.Host = "localhost:3098"
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "garbage"})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("garbage cookie: got %d, want 401", rec.Code)
	}
}

func TestRequireAuthSessionRevocation(t *testing.T) {
	cfg := testConfig(t)
	handler := RequireAuth(cfg)(okHandler())

	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	serve := func(tok string) int {
		req := httptest.NewRequest("GET", "/api/files", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := serve(token); code != http.StatusOK {
		t.Fatalf("before revoke: got %d, want 200", code)
	}
	if _, err := cfg.BumpSessionVersion(); err != nil {
		t.Fatal(err)
	}
	if code := serve(token); code != http.StatusUnauthorized {
		t.Fatalf("after revoke: got %d, want 401", code)
	}
	fresh, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	if code := serve(fresh); code != http.StatusOK {
		t.Fatalf("fresh token after revoke: got %d, want 200", code)
	}
}
