package handlers

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
)

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	path := filepath.Join(dir, "oauth_config.json")
	content := `{"secret_key":"353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a","token_encryption_key":"368301c2b7276bc34a983b3db7737af6cf03bb8826bd6365ef02143560e51f91","root_folder_id":"abc","admin_username":"admin","admin_password_hash":"$2a$10$abcdefghijklmnopqrstuuVZp6FqJ0J0J0J0J0J0J0J0J0J0J0J0J0"}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestHealth(t *testing.T) {
	cfg := testConfig(t)
	rec := httptest.NewRecorder()
	Health(cfg, drive.NewPool(cfg)).ServeHTTP(rec, httptest.NewRequest("GET", "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", rec.Code)
	}
	// Unauthenticated health is minimal: no account counts leaked.
	if strings.Contains(rec.Body.String(), `"accounts"`) ||
		!strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected unauthenticated body: %s", rec.Body.String())
	}
	// Authenticated health is detailed: empty pool = degraded.
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	Health(cfg, drive.NewPool(cfg)).ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `"degraded"`) ||
		!strings.Contains(rec.Body.String(), `"accounts":0`) {
		t.Fatalf("unexpected authenticated body: %s", rec.Body.String())
	}
}

func TestDownloadTicketValidation(t *testing.T) {
	cfg := testConfig(t)
	handler := DownloadTicket(cfg)

	req := httptest.NewRequest("POST", "/api/download/bad%20id/ticket", nil)
	req.SetPathValue("file_id", "bad id")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid id: got %d, want 400", rec.Code)
	}

	// No identified session: fail closed (L10), no unbound ticket.
	req = httptest.NewRequest("POST", "/api/download/file123/ticket", nil)
	req.SetPathValue("file_id", "file123")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("valid id without session: got %d, want 401", rec.Code)
	}

	session, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest("POST", "/api/download/file123/ticket", nil)
	req.SetPathValue("file_id", "file123")
	req.Header.Set("Authorization", "Bearer "+session)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid id: got %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"ticket"`) {
		t.Fatalf("no ticket in body: %s", rec.Body.String())
	}
}

func TestRandomHex(t *testing.T) {
	a, err := randomHex(24)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 48 {
		t.Fatalf("len = %d, want 48 hex chars", len(a))
	}
	b, err := randomHex(24)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two random values are identical")
	}
}

func TestOAuthLoginWithoutCredentials(t *testing.T) {
	cfg := testConfig(t)
	rec := httptest.NewRecorder()
	OAuthLogin(cfg, nil).ServeHTTP(rec, httptest.NewRequest("GET", "/api/auth/google/login", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("got %d, want 500 when OAuth credentials are unset", rec.Code)
	}
}

func TestAuditTrail(t *testing.T) {
	cfg := testConfig(t)
	auditLog(cfg, "login", "admin")
	auditLog(cfg, "delete", "file123 via a@example.com")
	rec := httptest.NewRecorder()
	AuditTrail(cfg).ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/audit", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	// Newest first.
	if strings.Index(body, "delete") > strings.Index(body, "login") {
		t.Fatalf("entries not newest-first: %s", body)
	}
}
