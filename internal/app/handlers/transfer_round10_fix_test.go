package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

// --- upload heartbeat fast path ---

func TestLazyUploadHeartbeatFastAndSlow(t *testing.T) {
	var refreshes atomic.Int32
	state := &uploadHeartbeatState{}
	fast := &lazyUploadHeartbeat{interval: time.Hour, state: state,
		refresh: func() { refreshes.Add(1) }}
	for i := 0; i < 100; i++ {
		fast.run(func() {})
	}
	if got := refreshes.Load(); got != 1 {
		t.Fatalf("100 fast phases refreshed %d times, want 1 (throttled)", got)
	}

	refreshes.Store(0)
	slow := &lazyUploadHeartbeat{interval: 5 * time.Millisecond,
		state:   &uploadHeartbeatState{},
		refresh: func() { refreshes.Add(1) }}
	slow.run(func() { time.Sleep(45 * time.Millisecond) })
	if got := refreshes.Load(); got < 3 {
		t.Fatalf("blocking phase refreshed %d times, want >=3 (stall protection kept)", got)
	}
}

// --- round10 fake Drive (upload/download/rename) ---

type round10FakeDrive struct {
	srv             *httptest.Server
	aboutCalls      atomic.Int32
	resolutionCalls atomic.Int32
	patchCalls      atomic.Int32
	listCalls       atomic.Int32
	getCalls        atomic.Int32
	uploadStatus    int
	landed          bool
	uploadAttempted atomic.Bool
}

func newRound10FakeDrive(t *testing.T, f *round10FakeDrive) *gdrive.Service {
	t.Helper()
	metas := map[string]map[string]interface{}{
		"abc": {"id": "abc", "name": "root", "parents": []string{},
			"trashed": false, "mimeType": drive.FolderMimeType},
		"short1":  fileMeta("short1", "link", shortcutMimeType, 0),
		"target1": fileMeta("target1", "real.txt", "text/plain", 5),
		"file1":   fileMeta("file1", "f.txt", "text/plain", 5),
	}
	metas["file1"]["owners"] = []map[string]interface{}{{"emailAddress": "a@example.com"}}
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/about", func(w http.ResponseWriter, r *http.Request) {
		f.aboutCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"storageQuota": map[string]interface{}{"limit": fmt.Sprint(1 << 30), "usage": "0"},
		})
	})
	mux.HandleFunc("/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		f.listCalls.Add(1)
		files := []map[string]interface{}{}
		if f.landed && f.uploadAttempted.Load() {
			files = append(files, map[string]interface{}{
				"id": "landed1", "name": "hello.txt", "size": "5",
				"parents": []string{"abc"}, "trashed": false,
				"mimeType":       "text/plain",
				"createdTime":    time.Now().UTC().Format(time.RFC3339Nano),
				"webContentLink": "https://example.com/dl",
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"files": files})
	})
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		if r.Method == http.MethodPatch {
			f.patchCalls.Add(1)
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			name, _ := body["name"].(string)
			if name == "" {
				name = "f.txt"
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": id, "name": name})
			return
		}
		f.getCalls.Add(1)
		if r.URL.Query().Get("alt") == "media" {
			if rng := r.Header.Get("Range"); rng != "" {
				// Honor single range over "hello" (round 33).
				var start, end int
				if _, err := fmt.Sscanf(rng, "bytes=%d-%d", &start, &end); err == nil &&
					start >= 0 && start < 5 && end >= start {
					if end > 4 {
						end = 4
					}
					w.Header().Set("Content-Range",
						fmt.Sprintf("bytes %d-%d/5", start, end))
					w.WriteHeader(http.StatusPartialContent)
					_, _ = io.WriteString(w, "hello"[start:end+1])
					return
				}
			}
			_, _ = io.WriteString(w, "hello")
			return
		}
		if strings.Contains(r.URL.Query().Get("fields"), "shortcutDetails") {
			f.resolutionCalls.Add(1)
			if id == "short1" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id": "short1",
					"shortcutDetails": map[string]interface{}{
						"targetId": "target1", "targetMimeType": "text/plain"},
				})
				return
			}
		}
		meta, ok := metas[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": 404, "message": "not found"}})
			return
		}
		_ = json.NewEncoder(w).Encode(meta)
	})
	mux.HandleFunc("/upload/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("uploadType") == "multipart" {
			f.uploadAttempted.Store(true)
			size := fakeDriveMultipartMediaSize(r)
			if f.uploadStatus != 0 {
				w.WriteHeader(f.uploadStatus)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"error": map[string]interface{}{
						"code": f.uploadStatus, "message": "storageQuotaExceeded",
						"errors": []map[string]interface{}{{"reason": "storageQuotaExceeded"}},
					}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": "uploaded1", "name": "hello.txt",
				"size": fmt.Sprint(size), "webContentLink": "https://example.com/dl"})
			return
		}
		w.Header().Set("Location", f.srv.URL+"/upload/session1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	})
	mux.HandleFunc("/upload/session1", func(w http.ResponseWriter, r *http.Request) {
		f.uploadAttempted.Store(true)
		body, _ := io.ReadAll(r.Body)
		if f.uploadStatus != 0 {
			w.WriteHeader(f.uploadStatus)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{
					"code": f.uploadStatus, "message": "storageQuotaExceeded",
					"errors": []map[string]interface{}{{"reason": "storageQuotaExceeded"}},
				}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"id": "uploaded1", "name": "hello.txt",
			"size": fmt.Sprint(len(body)), "webContentLink": "https://example.com/dl"})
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

// Invalid multipart / no file / bad folder must not probe quota:
// account selection is deferred until the file part validates.
func TestUploadInvalidMultipartNoQuotaProbe(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	fake := &round10FakeDrive{}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", newRound10FakeDrive(t, fake))
	handler := Upload(cfg, pool)

	// Not multipart at all (chunked).
	req := httptest.NewRequest("POST", "/api/upload", strings.NewReader("hello"))
	req.Header.Set("Content-Type", "text/plain")
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("non-multipart: got %d (%s), want 400", rec.Code, rec.Body.String())
	}

	// Multipart with only a field, no file.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("folder_id", "abc")
	_ = mw.Close()
	req = httptest.NewRequest("POST", "/api/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.ContentLength = -1
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("no file: got %d (%s), want 400", rec.Code, rec.Body.String())
	}

	// File with an invalid folder_id.
	buf.Reset()
	mw = multipart.NewWriter(&buf)
	_ = mw.WriteField("folder_id", "bad id!")
	part, _ := mw.CreateFormFile("file", "hello.txt")
	_, _ = part.Write([]byte("hello"))
	_ = mw.Close()
	req = httptest.NewRequest("POST", "/api/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.ContentLength = -1
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad folder: got %d (%s), want 400", rec.Code, rec.Body.String())
	}

	if got := fake.aboutCalls.Load(); got != 0 {
		t.Fatalf("quota probed %d times for invalid uploads, want 0", got)
	}
}

// --- ambiguous Drive-leg errors / landed upload ---

func TestAmbiguousDriveUploadError(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("connection reset"), true},
		{context.Canceled, true},
		{&googleapi.Error{Code: 400}, false},
		{&googleapi.Error{Code: 401}, false},
		{&googleapi.Error{Code: 403}, false},
		{&googleapi.Error{Code: 404}, false},
		{&googleapi.Error{Code: 408}, true},
		{&googleapi.Error{Code: 429}, true},
		{&googleapi.Error{Code: 500}, true},
		{&googleapi.Error{Code: 501}, true},
	} {
		if got := isAmbiguousDriveUploadError(tc.err); got != tc.want {
			t.Errorf("isAmbiguous(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestPickLandedUpload(t *testing.T) {
	now := time.Now()
	mk := func(id string, created time.Time) *gdrive.File {
		return &gdrive.File{Id: id, Name: "hello.txt", Size: 5,
			Parents: []string{"abc"}, MimeType: "text/plain",
			CreatedTime: created.UTC().Format(time.RFC3339Nano)}
	}
	if got := pickLandedUpload([]*gdrive.File{mk("a", now)}, "abc", "hello.txt", 5, now.Add(-time.Minute), nil); got == nil || got.Id != "a" {
		t.Fatalf("single match: got %v", got)
	}
	if got := pickLandedUpload([]*gdrive.File{mk("old", now.Add(-time.Hour))}, "abc", "hello.txt", 5, now.Add(-time.Minute), nil); got != nil {
		t.Fatal("pre-existing twin claimed")
	}
	if got := pickLandedUpload([]*gdrive.File{mk("a", now), mk("b", now)}, "abc", "hello.txt", 5, now.Add(-time.Minute), nil); got != nil {
		t.Fatal("two candidates claimed")
	}
	wrong := mk("a", now)
	wrong.Size = 6
	if got := pickLandedUpload([]*gdrive.File{wrong}, "abc", "hello.txt", 5, now.Add(-time.Minute), nil); got != nil {
		t.Fatal("wrong-size match claimed")
	}
	trashed := mk("a", now)
	trashed.Trashed = true
	if got := pickLandedUpload([]*gdrive.File{trashed}, "abc", "hello.txt", 5, now.Add(-time.Minute), nil); got != nil {
		t.Fatal("trashed match claimed")
	}
}

func TestUploadAmbiguousErrorLandedDetected(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	oldDelay := landedUploadLookupDelay
	landedUploadLookupDelay = 0
	defer func() { landedUploadLookupDelay = oldDelay }()
	cfg := testConfig(t)
	// Round 14 M5: every same-name leg poisons its successor
	// for skew+lookup; clear any tombstone left by an earlier
	// upload test of abc/hello.txt so this leg is judged alone.
	uploadTwinRegistry.Lock()
	delete(uploadTwinRegistry.byKey, uploadTwinKey{"abc", "hello.txt"})
	uploadTwinRegistry.Unlock()
	// 308: the resumable client surfaces it immediately as a
	// plain (ambiguous) error without its 32s chunk-retry loop,
	// standing in for a network/5xx failure after the final chunk.
	fake := &round10FakeDrive{uploadStatus: http.StatusPermanentRedirect, landed: true}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", newRound10FakeDrive(t, fake))
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, uploadRequest(t, []byte("hello"), true))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "landed1") {
		t.Fatalf("landed upload: got %d (%s), want 200 landed1", rec.Code, rec.Body.String())
	}
	if fake.listCalls.Load() == 0 {
		t.Fatal("landed-upload lookup never ran")
	}
}

func TestUploadDefinitiveErrorNoLandedLookup(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	// Clear any same-name tombstone (see ambiguous test):
	// judged alone, the pre-leg snapshot runs exactly once.
	uploadTwinRegistry.Lock()
	delete(uploadTwinRegistry.byKey, uploadTwinKey{"abc", "hello.txt"})
	uploadTwinRegistry.Unlock()
	fake := &round10FakeDrive{uploadStatus: http.StatusForbidden, landed: true}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", newRound10FakeDrive(t, fake))
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, uploadRequest(t, []byte("hello"), true))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("quota rejection: got %d (%s), want 502", rec.Code, rec.Body.String())
	}
	// Round 11: exactly one list call — the pre-leg candidate
	// snapshot. No post-error landed lookup for a definitive
	// rejection.
	if got := fake.listCalls.Load(); got != 1 {
		t.Fatalf("list calls = %d, want 1 (pre-leg snapshot only)", got)
	}
}

// --- shortcut cache + multi-range ---

func TestShortcutCacheBoundedAndKeyed(t *testing.T) {
	clearShortcutCache()
	defer clearShortcutCache()
	oldTTL := shortcutCacheTTL
	defer func() { shortcutCacheTTL = oldTTL }()
	file := &gdrive.File{Id: "target1", Name: "real.txt", MimeType: "text/plain", Size: 5}
	for i := 0; i < shortcutCacheMaxEntries+50; i++ {
		shortcutCachePut(shortcutCacheKey{root: "abc", id: fmt.Sprint(i)}, "target1", file)
	}
	shortcutCache.Lock()
	n := len(shortcutCache.entries)
	shortcutCache.Unlock()
	if n > shortcutCacheMaxEntries {
		t.Fatalf("cache holds %d entries, bound %d", n, shortcutCacheMaxEntries)
	}
	// Keyed by root: same id under another root misses.
	if _, ok := shortcutCacheGet(shortcutCacheKey{root: "other", id: "200"}); ok {
		t.Fatal("hit under wrong root")
	}
	// Expiry.
	shortcutCacheTTL = 10 * time.Millisecond
	shortcutCachePut(shortcutCacheKey{root: "abc", id: "exp"}, "target1", file)
	time.Sleep(25 * time.Millisecond)
	if _, ok := shortcutCacheGet(shortcutCacheKey{root: "abc", id: "exp"}); ok {
		t.Fatal("expired entry served")
	}
}

func TestDownloadShortcutCachedAndMultiRange(t *testing.T) {
	cfg := testConfig(t)
	fake := &round10FakeDrive{}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", newRound10FakeDrive(t, fake))
	drive.ClearFindCache()
	defer drive.ClearFindCache()
	clearShortcutCache()
	defer clearShortcutCache()
	handler := Download(cfg, pool)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, downloadReq("short1", ""))
	if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
		t.Fatalf("first shortcut download: %d %q", rec.Code, rec.Body.String())
	}
	resolutionAfterFirst := fake.resolutionCalls.Load()
	getsAfterFirst := fake.getCalls.Load()
	if resolutionAfterFirst == 0 {
		t.Fatal("shortcut resolution never ran")
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, downloadReq("short1", ""))
	if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
		t.Fatalf("second shortcut download: %d %q", rec.Code, rec.Body.String())
	}
	if got := fake.resolutionCalls.Load(); got != resolutionAfterFirst {
		t.Fatalf("resolution re-ran on cache hit: %d -> %d", resolutionAfterFirst, got)
	}
	if fake.getCalls.Load() <= getsAfterFirst {
		t.Fatal("fresh ancestry check did not run on cache hit")
	}

	// Multi-range: full body 200, not 416.
	req := downloadReq("target1", "")
	req.Header.Set("Range", "bytes=0-1,3-4")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "hello" ||
		rec.Header().Get("Content-Range") != "" {
		t.Fatalf("multi-range: %d %q CR=%q", rec.Code, rec.Body.String(),
			rec.Header().Get("Content-Range"))
	}
	// No satisfiable part: 416. Malformed part: the
	// range-set is invalid and ignored with 200 (round 33,
	// RFC 9110).
	req = downloadReq("target1", "")
	req.Header.Set("Range", "bytes=0-1,foo")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
		t.Fatalf("Range malformed multi: got %d %q, want 200 full body", rec.Code, rec.Body.String())
	}
	for _, hdr := range []string{"bytes=100-200,300-400"} {
		req = downloadReq("target1", "")
		req.Header.Set("Range", hdr)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestedRangeNotSatisfiable {
			t.Fatalf("Range %q: got %d, want 416", hdr, rec.Code)
		}
	}
}

func TestParseRangeList(t *testing.T) {
	for _, tc := range []struct {
		hdr                string
		satisfiable, valid bool
	}{
		{"bytes=0-1,3-4", true, true},
		{"bytes=-2,0-0", true, true},
		{"bytes=100-200,300-400", false, true},
		{"bytes=0-1,foo", false, false},
		{"bytes=0-1", false, false},
		{"items=0-1,3-4", false, false},
	} {
		sat, valid := parseRangeList(tc.hdr, 5)
		if sat != tc.satisfiable || valid != tc.valid {
			t.Errorf("parseRangeList(%q) = %v,%v want %v,%v",
				tc.hdr, sat, valid, tc.satisfiable, tc.valid)
		}
	}
}

// --- rename/move: no-op, stripes, bounded reload ---

func renameReq(id, body string) *http.Request {
	req := httptest.NewRequest("PATCH", "/api/files/"+id, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("file_id", id)
	return req
}

func TestRenameMoveNoOpSkipsDriveUpdate(t *testing.T) {
	cfg := testConfig(t)
	fake := &round10FakeDrive{}
	pool := drive.NewPool(cfg)
	pool.ReloadThrottled(context.Background())
	pool.SetClient("a@example.com", newRound10FakeDrive(t, fake))
	handler := RenameMoveFile(cfg, pool)

	for _, body := range []string{
		`{"name":"f.txt"}`,                   // same name
		`{"parent_id":"abc"}`,                // already sole parent
		`{"name":"f.txt","parent_id":"abc"}`, // both no-op
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, renameReq("file1", body))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "f.txt") {
			t.Fatalf("no-op %s: %d (%s)", body, rec.Code, rec.Body.String())
		}
	}
	if got := fake.patchCalls.Load(); got != 0 {
		t.Fatalf("no-op rename/move issued %d Drive updates, want 0", got)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, renameReq("file1", `{"name":"g.txt"}`))
	if rec.Code != http.StatusOK || fake.patchCalls.Load() != 1 {
		t.Fatalf("real rename: %d (%s) patches=%d", rec.Code, rec.Body.String(), fake.patchCalls.Load())
	}
}

func TestRenameMoveStripesAndBoundedReload(t *testing.T) {
	unlock, ok := lockSemCtx(context.Background(), renameMoveStripe("file1"))
	if !ok {
		t.Fatal("stripe lock failed")
	}
	defer unlock()
	// Same file: bounded wait fails on ctx.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok := lockSemCtx(ctx, renameMoveStripe("file1")); ok {
		t.Fatal("same-file stripe acquired while held")
	}
	// Global folder-move lock is independent of a file stripe.
	gunlock, ok := lockRenameMoveCtx(context.Background())
	if !ok {
		t.Fatal("global lock blocked by file stripe")
	}
	gunlock()

	// Reload wait is bounded by ctx even if the load blocks.
	release := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	reload := func(context.Context) bool {
		defer wg.Done()
		<-release
		return true
	}
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if boundedReload(ctx, reload) {
		t.Fatal("boundedReload reported success for a blocked load")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("boundedReload waited %s past ctx", elapsed)
	}
	close(release)
	wg.Wait()
}

// --- DeleteAccount lock wait ---

func TestDeleteAccountLockWaitBounded(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	oldWait := deleteAccountLockWait
	deleteAccountLockWait = 50 * time.Millisecond
	defer func() { deleteAccountLockWait = oldWait }()

	accountGrantMu.Lock()
	defer accountGrantMu.Unlock()
	req := httptest.NewRequest("DELETE", "/api/storage/accounts/a@example.com", nil)
	req.SetPathValue("email", "a@example.com")
	req.Header.Set("X-Step-Up-Password-B64",
		base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
	rec := httptest.NewRecorder()
	start := time.Now()
	DeleteAccount(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("held grant lock: got %d (%s), want 503", rec.Code, rec.Body.String())
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("DeleteAccount waited %s for the grant lock", elapsed)
	}
}

// --- static gzip If-Modified-Since ---

func TestServeStaticGzipIfModifiedSince(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.js")
	if err := os.WriteFile(path, bytes.Repeat([]byte("console.log(1);\n"), 200), 0o644); err != nil {
		t.Fatal(err)
	}
	mtime := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", "/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("If-Modified-Since", mtime.UTC().Format(http.TimeFormat))
	rec := httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public, max-age=3600")
	if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
		t.Fatalf("gzip IMS hit: %d body=%d bytes, want 304 empty", rec.Code, rec.Body.Len())
	}
	if rec.Header().Get("Last-Modified") == "" {
		t.Fatal("304 missing Last-Modified")
	}

	// Stale IMS: full gzip 200.
	req = httptest.NewRequest("GET", "/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("If-Modified-Since", mtime.Add(-time.Hour).UTC().Format(http.TimeFormat))
	rec = httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public, max-age=3600")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip stale IMS: %d enc=%q", rec.Code, rec.Header().Get("Content-Encoding"))
	}

	// Non-matching If-None-Match takes precedence over fresh IMS.
	req = httptest.NewRequest("GET", "/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("If-None-Match", `"nope"`)
	req.Header.Set("If-Modified-Since", mtime.UTC().Format(http.TimeFormat))
	rec = httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public, max-age=3600")
	if rec.Code != http.StatusOK {
		t.Fatalf("INM precedence: got %d, want 200", rec.Code)
	}
}
