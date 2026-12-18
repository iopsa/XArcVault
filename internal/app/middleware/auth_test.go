package middleware

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/crypto"
)

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	path := filepath.Join(dir, "oauth_config.json")
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"abc"}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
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

	ticket, err := crypto.SignDownloadTicket(cfg.SecretKey(), "file123", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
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
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cookie session: got %d, want 200", rec.Code)
	}
	req = httptest.NewRequest("GET", "/api/files", nil)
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
