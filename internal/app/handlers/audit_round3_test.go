package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// Import installs targetSV into the restored config file itself
// (pre-reload), so no window exists where backup SV is live.
func TestImportInstallsSessionVersionInConfig(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	body := validBackupJSON(t, map[string]interface{}{"session_version": 20}, "")
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("import: %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.SessionVersion() != 21 {
		t.Fatalf("sv = %d, want 21", cfg.SessionVersion())
	}
	data, err := os.ReadFile(cfg.ConfigPath())
	if err != nil || !strings.Contains(string(data), `"session_version": 21`) {
		t.Fatalf("config file does not carry target sv: %v %s", err, data)
	}
	// A session minted under the backup key at the backup version is dead.
	token, err := crypto.SignAdmin("48eda9d02f517a33dca485c2809bd6bf6d2b72dc612a3e6d68ad9f0c6a092291", time.Hour, 20)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := adminSessionToken(cfg, func() *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		return r
	}()); ok {
		t.Fatal("backup-resurrected session accepted")
	}
}

// Import of the same TOTP secret keeps max(current, backup) counter.
// Both step-up factors are required, and the consumed step-up code's
// counter is part of "current": it must not replay after the import.
func TestImportTOTPCounterMaxSameSecret(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	secret := enableTOTPForTest(t, cfg)
	_, counterBefore := cfg.TOTPState()
	aead, err := crypto.NewSecretAEAD("eb0106552b748dd873241cf72f319034e6bece6117616f27dc74a200bdf7fe9b")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := crypto.EncryptSecret(aead, secret)
	if err != nil {
		t.Fatal(err)
	}
	backupCounter := counterBefore - 50
	body := validBackupJSON(t, map[string]interface{}{
		"totp_secret":       enc,
		"totp_last_counter": backupCounter,
	}, "")
	code, err := crypto.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req := stepUpReq("POST", "/api/admin/backup", body)
	req.Header.Set("X-Step-Up-Totp", code)
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("import: %d (%s)", rec.Code, rec.Body.String())
	}
	gotSecret, gotCounter := cfg.TOTPState()
	// The step-up code consumed counterBefore+1; the imported
	// counter is max(consumed, backup), never the backup's older one.
	if gotSecret != secret || gotCounter < counterBefore+1 {
		t.Fatalf("TOTP after import = (%q,%d), want same secret counter >= %d (max of consumed step-up and backup %d)",
			gotSecret, gotCounter, counterBefore+1, backupCounter)
	}
	data, _ := os.ReadFile(cfg.ConfigPath())
	if !strings.Contains(string(data), fmt.Sprintf(`"totp_last_counter": %d`, gotCounter)) {
		t.Fatalf("config file counter not max-installed: %s", data)
	}
}

// Export/import fingerprint preflight refuses a semantic external
// change before touching anything.
func TestBackupFingerprintPreflight(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	data, err := os.ReadFile(cfg.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	external := strings.Replace(string(data), `"root_folder_id": "abc"`, `"root_folder_id": "evil"`, 1)
	if external == string(data) {
		external = strings.Replace(string(data), `"abc"`, `"evil"`, 1)
	}
	if err := os.WriteFile(cfg.ConfigPath(), []byte(external), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "config_changed_on_disk") {
		t.Fatalf("export over external change: %d (%s)", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", validBackupJSON(t, nil, "")))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "config_changed_on_disk") {
		t.Fatalf("import over external change: %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.RootFolderID() != "abc" {
		t.Fatal("live config changed by refused import")
	}
}

// SA filenames: case-folded reserved/duplicate rejection, keep-set
// replacement, and non-SA collision detection.
func TestServiceAccountCaseFoldRules(t *testing.T) {
	sa := func(email string) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(
			`{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----","client_email":%q}`, email))
	}
	if err := validateServiceAccounts(map[string]json.RawMessage{
		"SA.json": sa("a@example.com"), "sa.json": sa("b@example.com"),
	}); err == nil {
		t.Fatal("case-fold duplicate SA filenames accepted")
	}
	if err := validateServiceAccounts(map[string]json.RawMessage{
		"OAuth_Tokens.JSON": sa("a@example.com"),
	}); err == nil {
		t.Fatal("case-fold reserved SA filename accepted")
	}
	if err := validateServiceAccounts(map[string]json.RawMessage{
		"sa.json ": sa("a@example.com"),
	}); err == nil {
		t.Fatal("trailing-space SA filename accepted")
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "SA.json"), []byte(sa("a@example.com")), 0o600); err != nil {
		t.Fatal(err)
	}
	// Keep-set under a case-variant spelling replaces, never deletes
	// the installed file or leaves both spellings.
	if err := installServiceAccounts(dir, map[string][]byte{"sa.json": []byte(sa("a@example.com"))}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "sa.json")); err != nil {
		t.Fatalf("installed sa.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "SA.json")); !os.IsNotExist(err) {
		t.Fatal("old SA.json spelling lingered")
	}
	// Non-SA case-variant collision is refused, file untouched.
	if err := os.WriteFile(filepath.Join(dir, "Notes.JSON"), []byte(`{"hello":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installServiceAccounts(dir, map[string][]byte{"notes.json": []byte(sa("b@example.com"))}); err == nil {
		t.Fatal("non-SA case-variant collision overwritten")
	}
	data, _ := os.ReadFile(filepath.Join(dir, "Notes.JSON"))
	if !strings.Contains(string(data), "hello") {
		t.Fatal("non-SA file modified by refused install")
	}
}

// DeleteAccount removes a same-email service account in the same
// step-up operation; SA-only accounts are removable too.
func TestDeleteAccountRemovesServiceAccount(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	saPath := filepath.Join(cfg.CredentialsDir(), "sa.json")
	sa := `{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----","client_email":"A@Example.com"}`
	if err := os.WriteFile(saPath, []byte(sa), 0o600); err != nil {
		t.Fatal(err)
	}
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	if err := os.WriteFile(tokensPath,
		[]byte(`{"a@example.com":{"refresh_token":"r","scopes":["https://www.googleapis.com/auth/drive"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	req := stepUpReq("DELETE", "/api/storage/accounts/a@example.com", "")
	req.SetPathValue("email", "a@example.com")
	rec := httptest.NewRecorder()
	DeleteAccount(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"service_account_removed":true`) {
		t.Fatalf("delete: %d (%s)", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(saPath); !os.IsNotExist(err) {
		t.Fatal("service account file survived account deletion")
	}
	data, _ := os.ReadFile(tokensPath)
	if strings.Contains(string(data), "a@example.com") {
		t.Fatal("OAuth token survived account deletion")
	}
	// SA-only.
	if err := os.WriteFile(saPath, []byte(sa), 0o600); err != nil {
		t.Fatal(err)
	}
	req = stepUpReq("DELETE", "/api/storage/accounts/a@example.com", "")
	req.SetPathValue("email", "a@example.com")
	rec = httptest.NewRecorder()
	DeleteAccount(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("SA-only delete: %d (%s)", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(saPath); !os.IsNotExist(err) {
		t.Fatal("SA-only account file survived deletion")
	}
}

// OAuth state/verifier expiry is embedded and enforced server-side.
func TestOAuthCookieExpiryEnforced(t *testing.T) {
	cfg := testConfig(t)
	session := "session-token"
	expired := signOAuthCookieAt(cfg, session, "state", "state1", "verifier1", time.Now().Add(-time.Minute))
	if _, ok := verifyOAuthCookie(cfg, session, "state", expired, "verifier1"); ok {
		t.Fatal("expired oauth cookie verified")
	}
	farFuture := signOAuthCookieAt(cfg, session, "state", "state1", "verifier1", time.Now().Add(24*time.Hour))
	if _, ok := verifyOAuthCookie(cfg, session, "state", farFuture, "verifier1"); ok {
		t.Fatal("far-future oauth cookie verified")
	}
	legacy := "state1." + strings.Repeat("a", 64)
	if _, ok := verifyOAuthCookie(cfg, session, "state", legacy, "verifier1"); ok {
		t.Fatal("legacy two-part oauth cookie verified")
	}
	fresh := signOAuthCookie(cfg, session, "state", "state1", "verifier1")
	if v, ok := verifyOAuthCookie(cfg, session, "state", fresh, "verifier1"); !ok || v != "state1" {
		t.Fatalf("fresh oauth cookie rejected: %q %v", v, ok)
	}
}

// Exact-fit reservation arithmetic.
func TestExactFitReservationNeed(t *testing.T) {
	if got := declaredReservationNeed(1000+multipartOverheadAllowance+200, 1000); got != 1000 {
		t.Errorf("declared exact-fit need = %d, want clamped 1000", got)
	}
	if got := declaredReservationNeed(500, 1000); got != 0 {
		t.Errorf("small declared need = %d, want 0 (grows during staging)", got)
	}
	if got := roundedReservationNeed(1000, 1000, false); got != 1000 {
		t.Errorf("chunked exact-fit rounded = %d, want 1000 not chunk-rounded", got)
	}
	if got := roundedReservationNeed(1000, 1<<30, false); got != reserveChunkBytes {
		t.Errorf("chunked rounded = %d, want %d", got, reserveChunkBytes)
	}
}

// A file that exactly fits the free space uploads (declared length
// includes multipart overhead above the limit).
func TestUploadExactFitDeclared(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	_, svc := newFakeUploadDrive(t, 1000)
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, uploadRequest(t, bytes.Repeat([]byte("x"), 1000), false))
	if rec.Code != http.StatusOK {
		t.Fatalf("exact-fit upload: %d (%s)", rec.Code, rec.Body.String())
	}
}

// Destination is re-verified FRESH before the Drive leg: trashed
// during staging rejects and nothing uploads.
func TestUploadDestFreshRecheckPreDrive(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	var fileGets atomic.Int32
	var uploads atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/about", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"storageQuota": map[string]interface{}{"limit": "1000000", "usage": "0"},
		})
	})
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		n := fileGets.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"id": "abc", "name": "root", "parents": []string{},
			"trashed": n > 1, "mimeType": drive.FolderMimeType,
		})
	})
	mux.HandleFunc("/upload/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		uploads.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, uploadRequest(t, []byte("hello"), false))
	if rec.Code != http.StatusGone {
		t.Fatalf("trashed-during-staging upload: %d (%s), want 410", rec.Code, rec.Body.String())
	}
	if uploads.Load() != 0 {
		t.Fatal("Drive leg ran despite fresh dest recheck failure")
	}
}

type flipBody struct {
	data []byte
	done bool
	fn   func()
}

func (b *flipBody) Read(p []byte) (int, error) {
	if !b.done {
		b.done = true
		b.fn()
	}
	if len(b.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}
func (b *flipBody) Close() error { return nil }

// Login snapshots AFTER body parse: enabling admin_domain_only
// while the body arrives blocks a loopback login.
func TestLoginSnapshotAfterBodyParse(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	payload := fmt.Sprintf(`{"username":"admin","password":%q}`, testAdminPassword)
	req := httptest.NewRequest("POST", "/api/auth/login", nil)
	req.Host = "localhost"
	req.Header.Set("Content-Type", "application/json")
	req.Body = &flipBody{data: []byte(payload), fn: func() {
		s := cfg.SettingsSnapshot()
		s.AdminDomainOnly = true
		if err := cfg.ApplySettings(s); err != nil {
			t.Error(err)
		}
	}}
	rec := httptest.NewRecorder()
	Login(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("login after gate enabled mid-body: %d (%s), want 403", rec.Code, rec.Body.String())
	}
}

// Settings apply + cookie reissue hold the write lock: the handler
// cannot complete while LockWrites is held elsewhere.
func TestSettingsCookieReissueInsideLockWrites(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	body := settingsPayload(cfg, map[string]string{"admin_password": "new-password-123"})
	unlock := cfg.LockWrites()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- postSettings(cfg, pool, body, testAdminPassword, "") }()
	select {
	case rec := <-done:
		unlock()
		t.Fatalf("settings completed (%d) while write lock held", rec.Code)
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	select {
	case rec := <-done:
		if rec.Code != http.StatusOK {
			t.Fatalf("settings after unlock: %d (%s)", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Header().Get("Set-Cookie"), "session") &&
			len(rec.Result().Cookies()) == 0 {
			t.Fatal("no session cookie reissued on credential change")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("settings never completed after unlock")
	}
}
