package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
	"drivestash/internal/app/middleware"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// DeleteAccount removes every case-variant key and revokes every
// distinct grant captured.
func TestDeleteAccountCaseVariantsRevoked(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	aead, _ := crypto.NewSecretAEAD(cfg.TokenKey())
	enc := func(v string) string {
		e, err := crypto.EncryptSecret(aead, v)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	store := fmt.Sprintf(`{
		"A@Example.com":{"token":%q,"refresh_token":%q,"scopes":["https://www.googleapis.com/auth/drive"]},
		"a@example.COM":{"token":%q,"refresh_token":%q,"scopes":["https://www.googleapis.com/auth/drive"]},
		"b@example.com":{"token":%q,"refresh_token":%q,"scopes":["https://www.googleapis.com/auth/drive"]}
	}`, enc("access-1"), enc("refresh-1"), enc("access-2"), enc("refresh-2"), enc("access-3"), enc("refresh-3"))
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var revoked []string
	orig := revokeOAuthTokenFn
	revokeOAuthTokenFn = func(refresh, access string) {
		mu.Lock()
		revoked = append(revoked, refresh)
		mu.Unlock()
	}
	defer func() { revokeOAuthTokenFn = orig }()

	req := httptest.NewRequest("DELETE", "/api/storage/accounts/a@example.com", nil)
	req.SetPathValue("email", "a@example.com")
	req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
	rec := httptest.NewRecorder()
	DeleteAccount(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: got %d (%s)", rec.Code, rec.Body.String())
	}
	data, _ := os.ReadFile(tokensPath)
	if strings.Contains(strings.ToLower(string(data)), "a@example.com") {
		t.Fatalf("case-variant account survived: %s", data)
	}
	if !strings.Contains(string(data), "b@example.com") {
		t.Fatalf("unrelated account removed: %s", data)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(revoked)
		mu.Unlock()
		if n == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(revoked) != 2 {
		t.Fatalf("revoked grants = %v, want both case-variant grants", revoked)
	}
	joined := strings.Join(revoked, ",")
	if !strings.Contains(joined, "refresh-1") || !strings.Contains(joined, "refresh-2") {
		t.Fatalf("revoked = %v, want refresh-1 and refresh-2", revoked)
	}
}

// Backup import preflight: a service-account filename colliding with
// an existing non-service-account file is refused, file untouched.
func TestBackupImportServiceAccountCollision(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	collidePath := filepath.Join(cfg.CredentialsDir(), "sa.json")
	if err := os.WriteFile(collidePath, []byte(`{"type":"authorized_user","note":"keep me"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	body := validBackupJSON(t, nil, "")
	// Inject a service account with the colliding filename.
	var backup map[string]interface{}
	if err := json.Unmarshal([]byte(body), &backup); err != nil {
		t.Fatal(err)
	}
	backup["service_accounts"] = map[string]interface{}{
		"sa.json": map[string]interface{}{
			"type":         "service_account",
			"client_email": "sa@project.iam.gserviceaccount.com",
			"private_key":  testSAPrivateKeyPEM,
			"token_uri":    "https://oauth2.googleapis.com/token",
		},
	}
	raw, _ := json.Marshal(backup)
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", string(raw)))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "service_account_collision") {
		t.Fatalf("import with SA collision: got %d (%s), want 409 service_account_collision", rec.Code, rec.Body.String())
	}
	data, _ := os.ReadFile(collidePath)
	if !strings.Contains(string(data), "keep me") {
		t.Fatalf("colliding non-SA file was overwritten: %s", data)
	}
	if cfg.SecretKey() != "353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a" {
		t.Fatal("live config changed by refused import")
	}
}

// Import warns about env-locked settings and clears sticky health.
func TestBackupImportEnvLockedWarningAndHealthClear(t *testing.T) {
	resetAuthLimitersForTest()
	t.Setenv("BACKEND_URL", "https://api.example.com")
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	pool.HandleAuthError(pool.CaptureHealthStamp("a@example.com"), fmt.Errorf("oauth2: invalid_grant"))
	if status, _ := pool.AccountHealth("a@example.com"); status != drive.HealthReconnectRequired {
		t.Fatalf("pre-import health = %s, want reconnect_required", status)
	}
	body := validBackupJSON(t, nil, "")
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("import: got %d (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "backend_url") ||
		!strings.Contains(rec.Body.String(), "environment") {
		t.Fatalf("import response lacks env-locked warning: %s", rec.Body.String())
	}
	if status, _ := pool.AccountHealth("a@example.com"); status != drive.HealthOK {
		t.Fatalf("post-import health = %s, want ok (sticky mark cleared)", status)
	}
}

// Step-up-bound TOTP enrollment holds the config write lock across
// proof + apply: it cannot proceed while another writer holds it.
func TestTOTPEnableBoundByWriteLock(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	secret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	code, err := crypto.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	body := `{"secret":"` + secret + `","code":"` + code + `"}`
	unlock := cfg.LockWrites()
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		TOTPEnable(cfg).ServeHTTP(rec, stepUpReq("POST", "/api/admin/totp/enable", body))
		done <- rec.Code
	}()
	select {
	case code := <-done:
		t.Fatalf("TOTPEnable completed (%d) while write lock held", code)
	case <-time.After(150 * time.Millisecond):
	}
	unlock()
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Fatalf("TOTPEnable after unlock: got %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TOTPEnable never completed after unlock")
	}
}

// fakeFolderDrive serves files.get for root/parent with a flippable
// trashed flag, files.list (empty) and files.create (counted).
type fakeFolderDrive struct {
	srv         *httptest.Server
	parentGets  atomic.Int32
	createCalls atomic.Int32
	trashed     atomic.Bool
}

func newFakeFolderDrive(t *testing.T) (*fakeFolderDrive, *gdrive.Service) {
	t.Helper()
	f := &fakeFolderDrive{}
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		switch id {
		case "abc":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": "abc", "parents": []string{}, "trashed": false, "mimeType": drive.FolderMimeType,
			})
		case "parent1":
			f.parentGets.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": "parent1", "parents": []string{"abc"}, "trashed": f.trashed.Load(), "mimeType": drive.FolderMimeType,
			})
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			f.createCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": "newfolder", "name": "x"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"files": []interface{}{}})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(f.srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	return f, svc
}

func createFolderReq() *http.Request {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("name", "x")
	_ = mw.WriteField("parent_id", "parent1")
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/api/folder", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

// CreateFolder re-verifies the destination fresh after acquiring the
// slot: a parent trashed while queued is rejected, nothing created.
func TestCreateFolderRechecksDestAfterSlot(t *testing.T) {
	cfg := testConfig(t)
	fake, svc := newFakeFolderDrive(t)
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)

	// Hold the find-or-create slot so the request queues after its
	// initial (passing) destination check.
	releaseSlot, ok := acquireFolderCreate(context.Background(), "parent1", "x")
	if !ok {
		t.Fatal("hold slot")
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		CreateFolder(cfg, pool).ServeHTTP(rec, createFolderReq())
		done <- rec
	}()
	// Wait for the initial check to read the parent, then trash it.
	deadline := time.Now().Add(5 * time.Second)
	for fake.parentGets.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("initial destination check never ran")
		}
		time.Sleep(5 * time.Millisecond)
	}
	fake.trashed.Store(true)
	releaseSlot()
	select {
	case rec := <-done:
		if rec.Code != http.StatusGone {
			t.Fatalf("create under trashed-while-queued parent: got %d (%s), want 410", rec.Code, rec.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CreateFolder never returned")
	}
	if fake.createCalls.Load() != 0 {
		t.Fatal("folder created despite trashed destination")
	}
}

// A busy slot answers 503 folder_create_busy with Retry-After (the
// panel retries exactly that), not a generic failure.
func TestCreateFolderBusy503(t *testing.T) {
	cfg := testConfig(t)
	_, svc := newFakeFolderDrive(t)
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)
	oldWait := folderCreateWaitTimeout
	folderCreateWaitTimeout = 50 * time.Millisecond
	defer func() { folderCreateWaitTimeout = oldWait }()
	releaseSlot, ok := acquireFolderCreate(context.Background(), "parent1", "x")
	if !ok {
		t.Fatal("hold slot")
	}
	defer releaseSlot()
	rec := httptest.NewRecorder()
	CreateFolder(cfg, pool).ServeHTTP(rec, createFolderReq())
	if rec.Code != http.StatusServiceUnavailable ||
		!strings.Contains(rec.Body.String(), "folder_create_busy") ||
		rec.Header().Get("Retry-After") == "" {
		t.Fatalf("busy create: got %d (%s) retry-after=%q, want 503 folder_create_busy + Retry-After",
			rec.Code, rec.Body.String(), rec.Header().Get("Retry-After"))
	}
}

// drainRest releases the upload semaphore before draining.
func TestDrainRestReleasesSemaphore(t *testing.T) {
	sem := middleware.NewSemaphore(1, "busy")
	var nestedCode int
	handler := sem.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mr, err := r.MultipartReader()
		if err != nil {
			t.Errorf("multipart reader: %v", err)
			return
		}
		part, err := mr.NextPart()
		if err != nil {
			t.Errorf("next part: %v", err)
			return
		}
		part.Close()
		w.WriteHeader(http.StatusBadRequest)
		drainRest(r, http.NewResponseController(w), mr)
		// The slot must be free now, while this handler still runs.
		nested := sem.Wrap(http.HandlerFunc(func(w2 http.ResponseWriter, r2 *http.Request) {
			w2.WriteHeader(http.StatusOK)
		}))
		rec2 := httptest.NewRecorder()
		nested.ServeHTTP(rec2, httptest.NewRequest("POST", "/api/upload", nil))
		nestedCode = rec2.Code
	}))
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("a", "1")
	_ = mw.WriteField("b", strings.Repeat("x", 10000))
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/api/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if nestedCode != http.StatusOK {
		t.Fatalf("nested upload after drainRest release: got %d, want 200 (slot freed)", nestedCode)
	}
}
