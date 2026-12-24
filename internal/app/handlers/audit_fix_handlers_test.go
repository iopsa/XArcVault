package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

// --- L9: staging write errors are 507/500, never 400 ---

type failingWriter struct{ err error }

func (w failingWriter) Write(p []byte) (int, error) { return 0, w.err }

func TestStagingWriteErrorStatus(t *testing.T) {
	_, err := copyStaging(
		failingWriter{&os.PathError{Op: "write", Path: "upload_x", Err: syscall.ENOSPC}},
		strings.NewReader("hello"), 0, nil, nil)
	if !errors.Is(err, errStagingWrite) || !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("ENOSPC staging err = %v, want wrapped errStagingWrite+ENOSPC", err)
	}
	if status, ok := stagingWriteStatus(err); !ok || status != http.StatusInsufficientStorage {
		t.Fatalf("ENOSPC status = %d,%v, want 507,true", status, ok)
	}

	_, err = copyStaging(
		failingWriter{&os.PathError{Op: "write", Path: "upload_x", Err: syscall.EIO}},
		strings.NewReader("hello"), 0, nil, nil)
	if status, ok := stagingWriteStatus(err); !ok || status != http.StatusInternalServerError {
		t.Fatalf("EIO status = %d,%v, want 500,true (err=%v)", status, ok, err)
	}

	// A client-side read error is not a staging failure.
	if _, ok := stagingWriteStatus(errors.New("connection reset")); ok {
		t.Fatal("read error misclassified as staging failure")
	}
}

// --- L11 + Security M7: export mapping, download_url, inline allowlist ---

func TestGoogleAppsExportAndDownloadable(t *testing.T) {
	cases := []struct {
		mime, exportMime, ext string
		downloadable          bool
	}{
		{"application/vnd.google-apps.document", "application/pdf", ".pdf", true},
		{"application/vnd.google-apps.presentation", "application/pdf", ".pdf", true},
		{"application/vnd.google-apps.spreadsheet",
			"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", ".xlsx", true},
		{"application/vnd.google-apps.drawing", "image/png", ".png", true},
		{shortcutMimeType, "", "", true},
		{"application/vnd.google-apps.form", "", "", false},
		{"application/vnd.google-apps.site", "", "", false},
		{"application/vnd.google-apps.map", "", "", false},
		{"text/plain", "", "", true},
		{"application/pdf", "", "", true},
	}
	for _, c := range cases {
		exportMime, ext, ok := googleAppsExport(c.mime)
		if c.exportMime == "" && ok {
			t.Fatalf("%s: unexpected export %s", c.mime, exportMime)
		}
		if c.exportMime != "" && (!ok || exportMime != c.exportMime || ext != c.ext) {
			t.Fatalf("%s: export = %s,%s,%v", c.mime, exportMime, ext, ok)
		}
		if got := isDownloadableMime(c.mime); got != c.downloadable {
			t.Fatalf("%s: downloadable = %v, want %v", c.mime, got, c.downloadable)
		}
		item := toFileItem(&gdrive.File{Id: "file1", Name: "f", MimeType: c.mime})
		if c.downloadable && item.DownloadURL == nil {
			t.Fatalf("%s: download_url omitted for downloadable type", c.mime)
		}
		if !c.downloadable && item.DownloadURL != nil {
			t.Fatalf("%s: download_url offered for non-downloadable type", c.mime)
		}
	}
}

func TestInlineAllowedAllowlist(t *testing.T) {
	for _, mime := range []string{
		"image/png", "image/jpeg", "video/mp4", "audio/mpeg",
		"application/pdf", "text/plain", "text/plain; charset=utf-8",
	} {
		if !inlineAllowed(mime) {
			t.Fatalf("%s must be inline-allowed", mime)
		}
	}
	for _, mime := range []string{
		"text/html", "image/svg+xml", "application/xml", "text/xml",
		"application/javascript", "application/json", "text/css",
		"application/octet-stream", "",
	} {
		if inlineAllowed(mime) {
			t.Fatalf("%s must be forced to attachment", mime)
		}
	}
}

// --- L14: owner classification + Drive error status mapping ---

func TestIsOwnerResultEmptyOwnerEmail(t *testing.T) {
	found := &drive.Found{
		Email: "a@example.com",
		File:  &gdrive.File{Owners: []*gdrive.User{{EmailAddress: ""}}},
	}
	if !isOwnerResult(found, "file1", nil) {
		t.Fatal("empty owner email must be unknown, not foreign")
	}
	found.File.Owners = []*gdrive.User{{EmailAddress: "  "}, nil}
	if !isOwnerResult(found, "file1", nil) {
		t.Fatal("blank/nil owners must be unknown, not foreign")
	}
	found.File.Owners = []*gdrive.User{{EmailAddress: "other@example.com"}}
	if isOwnerResult(found, "file1", nil) {
		t.Fatal("known foreign owner must not match")
	}
}

func TestDriveErrorStatusMapping(t *testing.T) {
	if got := driveErrorStatus(&googleapi.Error{Code: 404}); got != http.StatusNotFound {
		t.Fatalf("404 -> %d", got)
	}
	if got := driveErrorStatus(&googleapi.Error{Code: 403}); got != http.StatusForbidden {
		t.Fatalf("403 -> %d", got)
	}
	for _, err := range []error{
		&googleapi.Error{Code: 401},
		&googleapi.Error{Code: 429},
		&googleapi.Error{Code: 500},
		errors.New("connection reset"),
	} {
		if got := driveErrorStatus(err); got != http.StatusBadGateway {
			t.Fatalf("%v -> %d, want 502", err, got)
		}
	}
}

// --- L15: rename/move serialization ---

func TestLockRenameMoveSerializes(t *testing.T) {
	unlock := lockRenameMove()
	acquired := make(chan func(), 1)
	go func() { acquired <- lockRenameMove() }()
	select {
	case release := <-acquired:
		release()
		unlock()
		t.Fatal("second rename/move lock acquired while first held")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	select {
	case release := <-acquired:
		release()
	case <-time.After(5 * time.Second):
		t.Fatal("second rename/move lock never acquired after release")
	}
}

// --- L10: ticket fail-closed on unidentifiable session ---

func TestDownloadTicketGarbageSessionFailsClosed(t *testing.T) {
	cfg := testConfig(t)
	req := httptest.NewRequest("POST", "/api/download/file123/ticket", nil)
	req.SetPathValue("file_id", "file123")
	req.Header.Set("Authorization", "Bearer not-a-real-token")
	rec := httptest.NewRecorder()
	DownloadTicket(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("garbage session: got %d (%s), want 401", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"ticket"`) {
		t.Fatal("ticket issued for unidentifiable session")
	}
}

// --- fake Drive for upload/download integration ---

type auditFakeDrive struct {
	srv         *httptest.Server
	aboutCalls  atomic.Int32
	limitFor    func(call int32) int64
	uploaded    atomic.Int32
	files       map[string]map[string]interface{}
	media       map[string]string
	exportBody  map[string]string
	updateCode  map[string]int
	shortcutFor map[string]string
}

func newAuditFakeDrive(t *testing.T, f *auditFakeDrive) *gdrive.Service {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/about", func(w http.ResponseWriter, r *http.Request) {
		call := f.aboutCalls.Add(1)
		limit := int64(1 << 30)
		if f.limitFor != nil {
			limit = f.limitFor(call)
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"storageQuota": map[string]interface{}{
				"limit": fmt.Sprint(limit), "usage": "0",
			},
		})
	})
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		if strings.HasSuffix(rest, "/export") {
			id := strings.TrimSuffix(rest, "/export")
			body, ok := f.exportBody[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", r.URL.Query().Get("mimeType"))
			_, _ = io.WriteString(w, body)
			return
		}
		id := rest
		if r.Method == http.MethodPatch {
			if code, ok := f.updateCode[id]; ok && code != http.StatusOK {
				w.WriteHeader(code)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"error": map[string]interface{}{"code": code, "message": "upstream failure"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": id, "name": "f"})
			return
		}
		if r.URL.Query().Get("alt") == "media" {
			body, ok := f.media[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			// Honour a single Range like real Drive (206 +
			// Content-Range) so capped/range downloads can
			// be tested end to end.
			if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
				var start, end int64
				if _, err := fmt.Sscanf(strings.TrimPrefix(rng, "bytes="), "%d-%d", &start, &end); err == nil &&
					start >= 0 && end >= start && start < int64(len(body)) {
					if end >= int64(len(body)) {
						end = int64(len(body)) - 1
					}
					w.Header().Set("Content-Range",
						fmt.Sprintf("bytes %d-%d/%d", start, end, len(body)))
					w.WriteHeader(http.StatusPartialContent)
					_, _ = io.WriteString(w, body[start:end+1])
					return
				}
			}
			_, _ = io.WriteString(w, body)
			return
		}
		if strings.Contains(r.URL.Query().Get("fields"), "shortcutDetails") {
			if target, ok := f.shortcutFor[id]; ok {
				// Target metadata request also carries shortcutDetails;
				// only the shortcut itself has a target.
				if _, isFile := f.files[id]; !isFile || f.files[id]["mimeType"] == shortcutMimeType {
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"id": id,
						"shortcutDetails": map[string]interface{}{
							"targetId": target, "targetMimeType": "text/plain",
						},
					})
					return
				}
			}
		}
		if id == "abc" {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": "abc", "name": "root", "parents": []string{},
				"trashed": false, "mimeType": drive.FolderMimeType,
			})
			return
		}
		meta, ok := f.files[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": 404, "message": "not found"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(meta)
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
		option.WithEndpoint(f.srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func fileMeta(id, name, mime string, size int) map[string]interface{} {
	return map[string]interface{}{
		"id": id, "name": name, "mimeType": mime,
		"size": fmt.Sprint(size), "parents": []string{"abc"}, "trashed": false,
	}
}

// --- L12: upload with no accounts / all unhealthy is 503 ---

func TestUploadNoAccounts503(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	rec := httptest.NewRecorder()
	Upload(cfg, drive.NewPool(cfg)).ServeHTTP(rec, uploadRequest(t, []byte("hello"), true))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("empty pool upload: got %d (%s), want 503", rec.Code, rec.Body.String())
	}
}

func TestUploadAllUnhealthy503(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	_, svc := newFakeUploadDrive(t, 1<<30)
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)
	pool.HandleAuthError(pool.CaptureHealthStamp("a@example.com"),
		errors.New("invalid_grant: token has been revoked"))
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, uploadRequest(t, []byte("hello"), true))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("all-unhealthy upload: got %d (%s), want 503", rec.Code, rec.Body.String())
	}
}

// --- M7: chunked upload past a stale free-space snapshot ---

func TestUploadChunkedStaleQuotaRefresh(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	// First quota probe: only 1000 free. Later probes: plenty (space
	// was freed outside the panel after the snapshot).
	fake := &auditFakeDrive{limitFor: func(call int32) int64 {
		if call == 1 {
			return 1000
		}
		return 1 << 30
	}}
	svc := newAuditFakeDrive(t, fake)
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, uploadRequest(t, bytes.Repeat([]byte("x"), 5000), true))
	if rec.Code != http.StatusOK {
		t.Fatalf("chunked upload past stale snapshot: got %d (%s), want 200",
			rec.Code, rec.Body.String())
	}
	if fake.uploaded.Load() != 1 {
		t.Fatal("upload never reached Drive")
	}
}

func TestUploadChunkedSwitchToFreshAccount(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	// A stays at 1000 free; B first probes 500 (so A is picked), then
	// has plenty. The switch must reconsider B against fresh quota.
	fakeA := &auditFakeDrive{limitFor: func(int32) int64 { return 1000 }}
	fakeB := &auditFakeDrive{limitFor: func(call int32) int64 {
		if call == 1 {
			return 500
		}
		return 1 << 30
	}}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", newAuditFakeDrive(t, fakeA))
	pool.SetClient("b@example.com", newAuditFakeDrive(t, fakeB))
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, uploadRequest(t, bytes.Repeat([]byte("x"), 5000), true))
	if rec.Code != http.StatusOK {
		t.Fatalf("chunked switch upload: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if fakeB.uploaded.Load() != 1 || fakeA.uploaded.Load() != 0 {
		t.Fatalf("uploaded A=%d B=%d, want A=0 B=1", fakeA.uploaded.Load(), fakeB.uploaded.Load())
	}
	if !strings.Contains(rec.Body.String(), "b@example.com") {
		t.Fatalf("response does not name account B: %s", rec.Body.String())
	}
}

// --- L11/Security M7/L13: download export, shortcut, CSP, transient ---

func downloadReq(id, query string) *http.Request {
	req := httptest.NewRequest("GET", "/api/download/"+id+query, nil)
	req.SetPathValue("file_id", id)
	return req
}

func TestDownloadExportDocAndSheet(t *testing.T) {
	cfg := testConfig(t)
	fake := &auditFakeDrive{
		files: map[string]map[string]interface{}{
			"doc1":   fileMeta("doc1", "Notes", "application/vnd.google-apps.document", 123),
			"sheet1": fileMeta("sheet1", "Budget", "application/vnd.google-apps.spreadsheet", 123),
			"form1":  fileMeta("form1", "Survey", "application/vnd.google-apps.form", 123),
		},
		exportBody: map[string]string{"doc1": "%PDF-fake", "sheet1": "xlsx-bytes"},
	}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", newAuditFakeDrive(t, fake))
	drive.ClearFindCache()
	defer drive.ClearFindCache()

	rec := httptest.NewRecorder()
	Download(cfg, pool).ServeHTTP(rec, downloadReq("doc1", "?inline=1"))
	if rec.Code != http.StatusOK || rec.Body.String() != "%PDF-fake" {
		t.Fatalf("doc export: got %d body=%q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/pdf" {
		t.Fatalf("doc export content-type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "inline") ||
		!strings.Contains(cd, "Notes.pdf") {
		t.Fatalf("doc export disposition = %q, want inline Notes.pdf", cd)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); csp != "default-src 'none'; sandbox" {
		t.Fatalf("CSP = %q", csp)
	}

	rec = httptest.NewRecorder()
	Download(cfg, pool).ServeHTTP(rec, downloadReq("sheet1", "?inline=1"))
	if rec.Code != http.StatusOK || rec.Body.String() != "xlsx-bytes" {
		t.Fatalf("sheet export: got %d body=%q", rec.Code, rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") ||
		!strings.Contains(cd, "Budget.xlsx") {
		t.Fatalf("sheet disposition = %q, want attachment Budget.xlsx", cd)
	}

	rec = httptest.NewRecorder()
	Download(cfg, pool).ServeHTTP(rec, downloadReq("form1", ""))
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("form download: got %d (%s), want 415", rec.Code, rec.Body.String())
	}
}

func TestDownloadShortcutAndHTMLInlineForcedAttachment(t *testing.T) {
	cfg := testConfig(t)
	fake := &auditFakeDrive{
		files: map[string]map[string]interface{}{
			"short1":  fileMeta("short1", "link", shortcutMimeType, 0),
			"target1": fileMeta("target1", "real.txt", "text/plain", 5),
			"html1":   fileMeta("html1", "evil.html", "text/html", 18),
			"svg1":    fileMeta("svg1", "evil.svg", "image/svg+xml", 4),
		},
		media:       map[string]string{"target1": "hello", "html1": "<script>x</script>", "svg1": "<svg"},
		shortcutFor: map[string]string{"short1": "target1"},
	}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", newAuditFakeDrive(t, fake))
	drive.ClearFindCache()
	defer drive.ClearFindCache()

	rec := httptest.NewRecorder()
	Download(cfg, pool).ServeHTTP(rec, downloadReq("short1", ""))
	if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
		t.Fatalf("shortcut download: got %d body=%q (%s)", rec.Code, rec.Body.String(), rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "real.txt") {
		t.Fatalf("shortcut disposition = %q, want target name", cd)
	}

	for _, id := range []string{"html1", "svg1"} {
		rec = httptest.NewRecorder()
		Download(cfg, pool).ServeHTTP(rec, downloadReq(id, "?inline=1"))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: got %d", id, rec.Code)
		}
		if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") {
			t.Fatalf("%s inline disposition = %q, want attachment", id, cd)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); csp != "default-src 'none'; sandbox" {
			t.Fatalf("%s CSP = %q", id, csp)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s missing nosniff", id)
		}
	}
}

func TestDownloadTransientMiss503VsDefinitive404(t *testing.T) {
	cfg := testConfig(t)
	fake := &auditFakeDrive{files: map[string]map[string]interface{}{}}
	pool := drive.NewPool(cfg)
	// Prime the reload throttle before pooling the fake, so the miss
	// path does not reload the pool from (empty) credentials.
	pool.ReloadThrottled(context.Background())
	pool.SetClient("a@example.com", newAuditFakeDrive(t, fake))
	drive.ClearFindCache()
	defer drive.ClearFindCache()

	rec := httptest.NewRecorder()
	Download(cfg, pool).ServeHTTP(rec, downloadReq("missing1", ""))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("healthy miss: got %d (%s), want 404", rec.Code, rec.Body.String())
	}

	pool.HandleAuthError(pool.CaptureHealthStamp("a@example.com"),
		errors.New("invalid_grant: token has been revoked"))
	drive.ClearFindCache()
	rec = httptest.NewRecorder()
	Download(cfg, pool).ServeHTTP(rec, downloadReq("missing2", ""))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unhealthy miss: got %d (%s), want 503", rec.Code, rec.Body.String())
	}
}

// --- L14: restore upstream status mapping ---

func TestRestoreUpstreamStatusMapping(t *testing.T) {
	for _, tc := range []struct {
		updateCode int
		want       int
	}{
		{http.StatusNotFound, http.StatusNotFound},
		{http.StatusForbidden, http.StatusForbidden},
		{http.StatusInternalServerError, http.StatusBadGateway},
	} {
		cfg := testConfig(t)
		meta := fileMeta("file1", "f.txt", "text/plain", 5)
		meta["trashed"] = true
		meta["owners"] = []map[string]interface{}{{"emailAddress": "a@example.com"}}
		fake := &auditFakeDrive{
			files:      map[string]map[string]interface{}{"file1": meta},
			updateCode: map[string]int{"file1": tc.updateCode},
		}
		pool := drive.NewPool(cfg)
		pool.ReloadThrottled(context.Background())
		pool.SetClient("a@example.com", newAuditFakeDrive(t, fake))
		req := httptest.NewRequest("POST", "/api/files/file1/restore", nil)
		req.SetPathValue("file_id", "file1")
		rec := httptest.NewRecorder()
		RestoreFile(cfg, pool).ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("update %d: restore got %d (%s), want %d",
				tc.updateCode, rec.Code, rec.Body.String(), tc.want)
		}
	}
}
