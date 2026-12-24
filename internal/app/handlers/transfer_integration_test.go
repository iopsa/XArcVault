package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"drivestash/internal/app/drive"
	"drivestash/internal/app/middleware"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// fakeUploadDrive is a minimal Drive API for upload integration tests:
// about.get quota, files.get for the root folder, and the resumable
// upload initiation + chunk PUT.
// fakeDriveMultipartMediaSize extracts the media part size
// from a Drive multipart/related upload body (round 33 M3:
// files up to one chunk upload single-request multipart
// instead of resumable). Returns -1 when unparseable.
func fakeDriveMultipartMediaSize(r *http.Request) int64 {
	_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		_, _ = io.Copy(io.Discard, r.Body)
		return -1
	}
	mr := multipart.NewReader(r.Body, params["boundary"])
	var size int64 = -1
	for {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		n, _ := io.Copy(io.Discard, part)
		size = n // media is the last part
	}
	return size
}

type fakeUploadDrive struct {
	srv        *httptest.Server
	aboutCalls atomic.Int32
	limit      int64
	uploaded   atomic.Int32
}

func newFakeUploadDrive(t *testing.T, limit int64) (*fakeUploadDrive, *gdrive.Service) {
	t.Helper()
	f := &fakeUploadDrive{limit: limit}
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/about", func(w http.ResponseWriter, r *http.Request) {
		f.aboutCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"storageQuota": map[string]interface{}{
				"limit": fmt.Sprint(f.limit), "usage": "0",
			},
		})
	})
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		// Root folder metadata for the destination check.
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"id": "abc", "name": "root", "parents": []string{},
			"trashed": false, "mimeType": drive.FolderMimeType,
		})
	})
	mux.HandleFunc("/upload/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("uploadType") == "multipart" {
			size := fakeDriveMultipartMediaSize(r)
			f.uploaded.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": "uploaded1", "name": "hello.txt",
				"size": fmt.Sprint(size), "webContentLink": "https://example.com/dl",
			})
			return
		}
		w.Header().Set("Location", f.srv.URL+"/upload/session1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	})
	mux.HandleFunc("/upload/session1", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.uploaded.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"id": "uploaded1", "name": "hello.txt",
			"size": fmt.Sprint(len(body)), "webContentLink": "https://example.com/dl",
		})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(f.srv.URL+"/drive/v3/"),
		option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	return f, svc
}

func uploadRequest(t *testing.T, content []byte, chunked bool) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("file", "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if chunked {
		req.ContentLength = -1
		req.TransferEncoding = []string{"chunked"}
	}
	return req
}

// End-to-end upload against a fake Drive, including quota accounting:
// the second upload must see the first upload's bytes already deducted
// from the cached quota (no re-probe, no overcommit).
func TestUploadIntegrationQuotaAccounting(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("UPLOAD_TMP_DIR", tmpDir)
	cfg := testConfig(t)
	// Free space fits one ~1.1KB declared upload, not two.
	fake, svc := newFakeUploadDrive(t, 1500)
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)
	handler := Upload(cfg, pool)

	content := bytes.Repeat([]byte("x"), 1000)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, uploadRequest(t, content, false))
	if rec.Code != http.StatusOK {
		t.Fatalf("first upload: got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "uploaded1") {
		t.Fatalf("first upload body missing file id: %s", rec.Body.String())
	}
	if fake.uploaded.Load() != 1 {
		t.Fatalf("drive uploads = %d, want 1", fake.uploaded.Load())
	}
	// Staging temp file cleaned up.
	if entries, _ := os.ReadDir(tmpDir); len(entries) != 0 {
		t.Fatalf("staging dir not cleaned: %v", entries)
	}

	// Second identical upload: cached quota was adjusted by the first
	// upload's 1000 bytes, so this no longer fits and is rejected
	// before reaching Drive — without re-probing quota.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, uploadRequest(t, content, false))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("second upload: got %d body=%s, want 413 from adjusted quota", rec.Code, rec.Body.String())
	}
	if fake.uploaded.Load() != 1 {
		t.Fatal("second upload reached Drive despite adjusted quota")
	}
	if fake.aboutCalls.Load() != 1 {
		t.Fatalf("quota probes = %d, want 1 (cache adjusted, not re-probed)", fake.aboutCalls.Load())
	}
}

// Chunked (no Content-Length) upload succeeds via incremental reservation.
func TestUploadIntegrationChunked(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	_, svc := newFakeUploadDrive(t, 1<<30)
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, uploadRequest(t, []byte("hello chunked world"), true))
	if rec.Code != http.StatusOK {
		t.Fatalf("chunked upload: got %d body=%s", rec.Code, rec.Body.String())
	}
}

// A second file part is rejected and the remaining body is drained
// synchronously (handler returns with the response, no background reader).
func TestUploadIntegrationSecondFileRejected(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	_, svc := newFakeUploadDrive(t, 1<<30)
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, name := range []string{"one.txt", "two.txt"} {
		part, _ := mw.CreateFormFile("file", name)
		_, _ = part.Write([]byte("data"))
	}
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/api/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		Upload(cfg, pool).ServeHTTP(rec, req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("upload handler hung draining rejected body")
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("second file: got %d body=%s, want 400", rec.Code, rec.Body.String())
	}
}

// Download short body: upstream promises (via metadata) 100 bytes but
// streams 5 chunked; proven at peek, answered 502 (round 34)
// instead of a truncated 200.
func TestDownloadShortBodyDestroysConnection(t *testing.T) {
	cfg := testConfig(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		if r.URL.Query().Get("alt") == "media" {
			// Chunked short body: no Content-Length to pre-check.
			w.Header().Set("Content-Type", "text/plain")
			if fl, ok := w.(http.Flusher); ok {
				_, _ = w.Write([]byte("short"))
				fl.Flush()
			}
			return
		}
		switch id {
		case "file1":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": "file1", "name": "f.txt", "mimeType": "text/plain",
				"size": "100", "parents": []string{"abc"}, "trashed": false,
			})
		case "abc":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": "abc", "name": "root", "parents": []string{},
				"trashed": false, "mimeType": drive.FolderMimeType,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	driveSrv := httptest.NewServer(mux)
	defer driveSrv.Close()
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(driveSrv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)
	drive.ClearFindCache()
	defer drive.ClearFindCache()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("file_id", "file1")
		Download(cfg, pool).ServeHTTP(w, r)
	}))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/download/file1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	// Round 34: the short body is proven during the peek
	// (5 of 100 promised bytes, then EOF), so the client
	// gets an honest 502 instead of a truncated 200.
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d body %q, want 502", resp.StatusCode, body)
	}
}

// copyIdleProgress cleans up its reader goroutine on write error: the
// blocked source is closed and the copy returns.
type blockingReader struct {
	first  bool
	closed chan struct{}
	once   sync.Once
}

func (b *blockingReader) Read(p []byte) (int, error) {
	if !b.first {
		b.first = true
		return copy(p, "chunk"), nil
	}
	<-b.closed
	return 0, errors.New("closed")
}

func (b *blockingReader) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

type errWriter struct{}

func (errWriter) Write(p []byte) (int, error) { return 0, errors.New("client gone") }

func TestCopyIdleProgressGoroutineCleanup(t *testing.T) {
	src := &blockingReader{closed: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := copyIdleProgress(errWriter{}, src, time.Minute, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("copy to failing writer must error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("copyIdleProgress hung on write error (goroutine cleanup broken)")
	}
	select {
	case <-src.closed:
	default:
		t.Fatal("source not closed on copy return")
	}
}

// AuditTrail snapshot: concurrent writers during reads neither race nor
// corrupt the newest-first window.
func TestAuditTrailConcurrentSnapshot(t *testing.T) {
	cfg := testConfig(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				auditLog(cfg, "event", fmt.Sprintf("w%d-%d", n, j))
			}
		}(i)
	}
	for i := 0; i < 10; i++ {
		rec := httptest.NewRecorder()
		AuditTrail(cfg).ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/audit", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("audit trail: got %d", rec.Code)
		}
	}
	wg.Wait()
	rec := httptest.NewRecorder()
	AuditTrail(cfg).ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/audit", nil))
	var out struct {
		Entries []auditEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 100 {
		t.Fatalf("entries = %d, want capped 100", len(out.Entries))
	}
}

// keyed folder-create acquisition times out instead of blocking forever.
func TestAcquireFolderCreateTimeout(t *testing.T) {
	old := folderCreateWaitTimeout
	folderCreateWaitTimeout = 50 * time.Millisecond
	defer func() { folderCreateWaitTimeout = old }()

	release, ok := acquireFolderCreate(context.Background(), "parent1", "NewFolder")
	if !ok {
		t.Fatal("first acquire should succeed")
	}
	start := time.Now()
	if _, ok := acquireFolderCreate(context.Background(), "parent1", "NewFolder"); ok {
		t.Fatal("second acquire while held should time out")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("acquire timeout took too long")
	}
	release()
	release2, ok := acquireFolderCreate(context.Background(), "parent1", "NewFolder")
	if !ok {
		t.Fatal("acquire after release should succeed")
	}
	release2()
}

// Session cookie naming: __Host- + Secure on HTTPS, plain fallback on
// HTTP, other variant expired either way.
func TestSetSessionCookieHostPrefix(t *testing.T) {
	cfg := testConfig(t)
	cookies := func(secure bool) map[string]*http.Cookie {
		req := httptest.NewRequest("POST", "/api/auth/login", nil)
		req.Host = "127.0.0.1:3098" // loopback dev host; non-loopback forces Secure
		req.RemoteAddr = "127.0.0.1:1234"
		if secure {
			req.Header.Set("X-Forwarded-Proto", "https")
		}
		rec := httptest.NewRecorder()
		setSessionCookie(cfg, rec, req, "tok", 3600)
		out := map[string]*http.Cookie{}
		for _, c := range rec.Result().Cookies() {
			out[c.Name] = c
		}
		return out
	}

	https := cookies(true)
	host := https[middleware.SecureSessionCookieName]
	if host == nil || !host.Secure || host.Path != "/" || host.Domain != "" || host.Value != "tok" {
		t.Fatalf("https session cookie = %+v, want __Host- Secure Path=/ host-only", host)
	}
	if plain := https[middleware.SessionCookieName]; plain == nil || plain.MaxAge >= 0 {
		t.Fatalf("plain variant must be expired on https: %+v", plain)
	}

	httpCookies := cookies(false)
	plain := httpCookies[middleware.SessionCookieName]
	if plain == nil || plain.Secure || plain.Value != "tok" {
		t.Fatalf("http session cookie = %+v, want plain fallback without Secure", plain)
	}
	if host := httpCookies[middleware.SecureSessionCookieName]; host == nil || host.MaxAge >= 0 || !host.Secure {
		t.Fatalf("__Host- variant must be expired with Secure on http: %+v", host)
	}
}
