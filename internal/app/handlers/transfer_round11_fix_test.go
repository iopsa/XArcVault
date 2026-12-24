package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// --- M4: landed-upload snapshot / pagination / retry ---

// landedListFake serves only files.list, delegating each call
// (1-based) to fn.
func landedListFake(t *testing.T, fn func(call int32, w http.ResponseWriter, r *http.Request)) (*gdrive.Service, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		fn(calls.Add(1), w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	return svc, &calls
}

func landedCandidateJSON(id string, created time.Time) map[string]interface{} {
	return map[string]interface{}{
		"id": id, "name": "hello.txt", "size": "5",
		"parents": []string{"abc"}, "trashed": false,
		"mimeType":       "text/plain",
		"createdTime":    created.UTC().Format(time.RFC3339Nano),
		"webContentLink": "https://example.com/dl",
	}
}

func TestLandedSnapshotExcludesPreexistingTwin(t *testing.T) {
	oldDelay := landedUploadLookupDelay
	landedUploadLookupDelay = 0
	defer func() { landedUploadLookupDelay = oldDelay }()
	now := time.Now()
	// Snapshot sees only the twin (created seconds ago, inside
	// the old skew window); the post-error list sees twin + the
	// file that actually landed. Only the new id may match.
	landed := atomic.Bool{}
	svc, _ := landedListFake(t, func(call int32, w http.ResponseWriter, r *http.Request) {
		files := []map[string]interface{}{landedCandidateJSON("twin1", now.Add(-5*time.Second))}
		if landed.Load() {
			files = append(files, landedCandidateJSON("new1", now))
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"files": files})
	})
	snap := snapshotLandedCandidates(context.Background(), svc, "abc", "hello.txt", 5)
	if !snap.complete {
		t.Fatal("snapshot incomplete")
	}
	landed.Store(true)
	got := lookupLandedUpload(context.Background(), svc, "abc", "hello.txt", 5,
		now.Add(-landedUploadClockSkew), snap)
	if got == nil || got.Id != "new1" {
		t.Fatalf("lookup = %v, want new1 (twin excluded by snapshot)", got)
	}
	// Twin alone after the error: nothing new landed, no claim.
	landed.Store(false)
	if got := lookupLandedUpload(context.Background(), svc, "abc", "hello.txt", 5,
		now.Add(-landedUploadClockSkew), snap); got != nil {
		t.Fatalf("pre-existing twin claimed as landed: %v", got.Id)
	}
	// Incomplete snapshot proves nothing.
	if got := lookupLandedUpload(context.Background(), nil, "abc", "hello.txt", 5,
		now, landedSnapshot{}); got != nil {
		t.Fatal("claim made from incomplete snapshot")
	}
}

func TestLandedListPaginationAndTransientRetry(t *testing.T) {
	oldDelay := landedUploadLookupDelay
	landedUploadLookupDelay = 0
	defer func() { landedUploadLookupDelay = oldDelay }()
	now := time.Now()
	// Call 1: transient 500 (retried). Call 2: page 1 with a
	// nextPageToken and no candidate. Call 3: page 2 with the
	// candidate. Lookup must paginate fully and claim it.
	svc, calls := landedListFake(t, func(call int32, w http.ResponseWriter, r *http.Request) {
		switch call {
		case 1:
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": 500, "message": "boom"}})
		case 2:
			if r.URL.Query().Get("pageToken") != "" {
				t.Errorf("pageToken on first page = %q", r.URL.Query().Get("pageToken"))
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"files": []map[string]interface{}{}, "nextPageToken": "p2"})
		default:
			if r.URL.Query().Get("pageToken") != "p2" {
				t.Errorf("pageToken = %q, want p2", r.URL.Query().Get("pageToken"))
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"files": []map[string]interface{}{landedCandidateJSON("new1", now)}})
		}
	})
	snap := landedSnapshot{ids: map[string]struct{}{}, complete: true}
	got := lookupLandedUpload(context.Background(), svc, "abc", "hello.txt", 5,
		now.Add(-time.Minute), snap)
	if got == nil || got.Id != "new1" {
		t.Fatalf("lookup = %v, want new1 after retry+pagination", got)
	}
	if calls.Load() != 3 {
		t.Fatalf("list calls = %d, want 3 (retry + 2 pages)", calls.Load())
	}
}

func TestLandedLookupIncompletePaginationNoClaim(t *testing.T) {
	oldDelay := landedUploadLookupDelay
	landedUploadLookupDelay = 0
	defer func() { landedUploadLookupDelay = oldDelay }()
	now := time.Now()
	// Every page carries a candidate AND a nextPageToken: past
	// the page cap the set is incomplete, so the candidate is
	// ambiguous and must not be claimed.
	svc, _ := landedListFake(t, func(call int32, w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"files":         []map[string]interface{}{landedCandidateJSON("new1", now)},
			"nextPageToken": fmt.Sprint(call),
		})
	})
	snap := landedSnapshot{ids: map[string]struct{}{}, complete: true}
	if got := lookupLandedUpload(context.Background(), svc, "abc", "hello.txt", 5,
		now.Add(-time.Minute), snap); got != nil {
		t.Fatalf("claimed %v from incomplete pagination", got.Id)
	}
	if snap2 := snapshotLandedCandidates(context.Background(), svc, "abc", "hello.txt", 5); snap2.complete {
		t.Fatal("snapshot past page cap reported complete")
	}
}

// --- M1 + dest-before-quota ---

func uploadToFolderRequest(t *testing.T, folderID string, chunked bool) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if folderID != "" {
		_ = mw.WriteField("folder_id", folderID)
	}
	part, err := mw.CreateFormFile("file", "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte("hello"))
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/api/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if chunked {
		req.ContentLength = -1
		req.TransferEncoding = []string{"chunked"}
	}
	return req
}

func TestUploadDestDeleteInProgress409NoQuota(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	fake := &round10FakeDrive{}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", newRound10FakeDrive(t, fake))
	deleteToken := nextDeleteToken()
	if claimFolderDeleteForTest("abc", deleteToken, nil) != claimOK {
		t.Fatal("could not register delete-in-progress")
	}
	defer releaseFolderDeleteToken(deleteToken, []string{"abc"})
	for _, chunked := range []bool{true, false} {
		rec := httptest.NewRecorder()
		Upload(cfg, pool).ServeHTTP(rec, uploadToFolderRequest(t, "", chunked))
		if rec.Code != http.StatusConflict ||
			!strings.Contains(rec.Body.String(), "being deleted") {
			t.Fatalf("chunked=%v: got %d (%s), want 409 being deleted",
				chunked, rec.Code, rec.Body.String())
		}
	}
	if got := fake.aboutCalls.Load(); got != 0 {
		t.Fatalf("quota probed %d times for delete-in-progress dest, want 0", got)
	}
}

func TestUploadDestValidatedBeforeQuotaProbe(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	fake := &round10FakeDrive{}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", newRound10FakeDrive(t, fake))
	// file1 exists inside the archive but is not a folder:
	// definitive 400, and (chunked especially) no quota probe /
	// invalidation may happen first.
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, uploadToFolderRequest(t, "file1", true))
	if rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "not a folder") {
		t.Fatalf("got %d (%s), want 400 not a folder", rec.Code, rec.Body.String())
	}
	if got := fake.aboutCalls.Load(); got != 0 {
		t.Fatalf("quota probed %d times before dest validation, want 0", got)
	}
}

// --- download: shortcut order bound/dedupe, multi-range+inline ---

func TestShortcutCacheOrderBoundedAndDeduped(t *testing.T) {
	clearShortcutCache()
	defer clearShortcutCache()
	oldTTL := shortcutCacheTTL
	defer func() { shortcutCacheTTL = oldTTL }()
	file := &gdrive.File{Id: "target1", Name: "real.txt", MimeType: "text/plain", Size: 5}
	key := shortcutCacheKey{root: "abc", id: "short1"}
	// Expire/re-put cycles of the same key must not grow order.
	shortcutCacheTTL = time.Millisecond
	for i := 0; i < 50; i++ {
		shortcutCachePut(key, "target1", file)
		time.Sleep(2 * time.Millisecond)
		_, _ = shortcutCacheGet(key) // expiry path
	}
	shortcutCachePut(key, "target1", file)
	shortcutCacheDelete(key)
	shortcutCachePut(key, "target1", file)
	shortcutCache.Lock()
	orderLen, entriesLen := len(shortcutCache.order), len(shortcutCache.entries)
	shortcutCache.Unlock()
	if orderLen != 1 || entriesLen != 1 {
		t.Fatalf("order=%d entries=%d, want 1/1 after expire/delete/re-put cycles",
			orderLen, entriesLen)
	}
	// Re-put refreshes FIFO position: fill to cap, re-put the
	// oldest, add one more — the second-oldest evicts, not it.
	clearShortcutCache()
	shortcutCacheTTL = time.Minute
	for i := 0; i < shortcutCacheMaxEntries; i++ {
		shortcutCachePut(shortcutCacheKey{root: "abc", id: fmt.Sprint(i)}, "target1", file)
	}
	shortcutCachePut(shortcutCacheKey{root: "abc", id: "0"}, "target1", file)
	shortcutCachePut(shortcutCacheKey{root: "abc", id: "new"}, "target1", file)
	if _, ok := shortcutCacheGet(shortcutCacheKey{root: "abc", id: "0"}); !ok {
		t.Fatal("re-put entry evicted first; position not refreshed")
	}
	if _, ok := shortcutCacheGet(shortcutCacheKey{root: "abc", id: "1"}); ok {
		t.Fatal("second-oldest should have evicted")
	}
	shortcutCache.Lock()
	orderLen = len(shortcutCache.order)
	shortcutCache.Unlock()
	if orderLen > shortcutCacheMaxEntries {
		t.Fatalf("order len %d exceeds bound %d", orderLen, shortcutCacheMaxEntries)
	}
}

func TestDownloadMultiRangeInlinePreviewCapped(t *testing.T) {
	cfg := testConfig(t)
	body := strings.Repeat("x", textPreviewCapBytes+1000)
	fake := &auditFakeDrive{
		files: map[string]map[string]interface{}{
			"big1": fileMeta("big1", "big.txt", "text/plain", len(body)),
		},
		media: map[string]string{"big1": body},
	}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", newAuditFakeDrive(t, fake))
	drive.ClearFindCache()
	defer drive.ClearFindCache()
	// Multi-range + inline (round 13 low, RFC-correct): the
	// Range is ignored and the full body served with 200 —
	// never a substituted 0..cap-1 206 the client did not ask
	// for. The no-Range inline preview still caps (panel path),
	// and a single explicit range is still honoured.
	req := downloadReq("big1", "?inline=1")
	req.Header.Set("Range", "bytes=0-1,3-4")
	rec := httptest.NewRecorder()
	Download(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() != len(body) ||
		rec.Header().Get("Content-Range") != "" {
		t.Fatalf("multi-range inline: %d len=%d CR=%q, want 200 full %d",
			rec.Code, rec.Body.Len(), rec.Header().Get("Content-Range"), len(body))
	}
	rec = httptest.NewRecorder()
	Download(cfg, pool).ServeHTTP(rec, downloadReq("big1", "?inline=1"))
	if rec.Code != http.StatusPartialContent || rec.Body.Len() != textPreviewCapBytes {
		t.Fatalf("no-range inline: %d len=%d, want 206 capped at %d",
			rec.Code, rec.Body.Len(), textPreviewCapBytes)
	}
}

// --- static: preconditions + variant-correct 304 ETag ---

func TestStaticPreconditionsGate304(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.js")
	if err := os.WriteFile(path, bytes.Repeat([]byte("console.log(1);\n"), 200), 0o644); err != nil {
		t.Fatal(err)
	}
	mtime := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	ims := mtime.UTC().Format(http.TimeFormat)

	// Fresh IMS but failing If-Match: 412, not 304.
	req := httptest.NewRequest("GET", "/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("If-Modified-Since", ims)
	req.Header.Set("If-Match", `"some-other-version"`)
	rec := httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public")
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("IMS + failing If-Match: got %d, want 412", rec.Code)
	}
	// Fresh IMS but failing If-Unmodified-Since: 412.
	req = httptest.NewRequest("GET", "/app.js", nil)
	req.Header.Set("If-Modified-Since", ims)
	req.Header.Set("If-Unmodified-Since", mtime.Add(-time.Hour).UTC().Format(http.TimeFormat))
	rec = httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public")
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("IMS + failing If-Unmodified-Since: got %d, want 412", rec.Code)
	}
	// Weak If-Match never satisfies strong comparison.
	req = httptest.NewRequest("GET", "/app.js", nil)
	plain := httptest.NewRecorder()
	serveStaticFile(plain, httptest.NewRequest("GET", "/app.js", nil), path, "public")
	req.Header.Set("If-Match", "W/"+plain.Header().Get("ETag"))
	rec = httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public")
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("weak If-Match: got %d, want 412", rec.Code)
	}
	// Passing If-Match (plain variant) + fresh IMS: 304.
	req = httptest.NewRequest("GET", "/app.js", nil)
	req.Header.Set("If-Modified-Since", ims)
	req.Header.Set("If-Match", plain.Header().Get("ETag"))
	rec = httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public")
	if rec.Code != http.StatusNotModified {
		t.Fatalf("IMS + passing If-Match: got %d, want 304", rec.Code)
	}
}

func TestStaticIMS304VariantETag(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.js")
	if err := os.WriteFile(path, bytes.Repeat([]byte("console.log(2);\n"), 200), 0o644); err != nil {
		t.Fatal(err)
	}
	mtime := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	ims := mtime.UTC().Format(http.TimeFormat)
	imsReq := func() *http.Request {
		req := httptest.NewRequest("GET", "/app.js", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		req.Header.Set("If-Modified-Since", ims)
		return req
	}
	// Cold gzip cache: variant unknown, 304 must not claim the
	// gzip ETag (the client may hold the plain variant).
	rec := httptest.NewRecorder()
	serveStaticFile(rec, imsReq(), path, "public")
	if rec.Code != http.StatusNotModified {
		t.Fatalf("cold IMS: got %d, want 304", rec.Code)
	}
	if etag := rec.Header().Get("ETag"); etag != "" {
		t.Fatalf("cold IMS 304 ETag = %q, want omitted (variant unknown)", etag)
	}
	// Warm the gzip cache with a full 200, then IMS 304 carries
	// the gzip variant ETag.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	serveStaticFile(rec, req, path, "public")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("warm gzip: %d enc=%q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	gzipETag := rec.Header().Get("ETag")
	rec = httptest.NewRecorder()
	serveStaticFile(rec, imsReq(), path, "public")
	if rec.Code != http.StatusNotModified || rec.Header().Get("ETag") != gzipETag {
		t.Fatalf("warm IMS: %d ETag=%q, want 304 %q", rec.Code, rec.Header().Get("ETag"), gzipETag)
	}

	// Incompressible asset: gzip request serves plain (negative
	// cache), so the IMS 304 must carry the PLAIN ETag, never
	// the gzip one.
	rnd := make([]byte, 8192)
	state := uint32(12345)
	for i := range rnd {
		state = state*1664525 + 1013904223
		rnd[i] = byte(state >> 24)
	}
	path2 := filepath.Join(dir, "blob.js")
	if err := os.WriteFile(path2, rnd, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path2, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/blob.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	serveStaticFile(rec, req, path2, "public")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") == "gzip" {
		t.Fatalf("incompressible: %d enc=%q, want plain 200", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	plainETag := rec.Header().Get("ETag")
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/blob.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("If-Modified-Since", ims)
	serveStaticFile(rec, req, path2, "public")
	if rec.Code != http.StatusNotModified || rec.Header().Get("ETag") != plainETag {
		t.Fatalf("incompressible IMS: %d ETag=%q, want 304 plain %q",
			rec.Code, rec.Header().Get("ETag"), plainETag)
	}
}

// --- files: truncated wording ---

func TestTruncatedDetailWording(t *testing.T) {
	if d := truncatedDetail("limit"); !strings.Contains(d, "Split it into subfolders") {
		t.Fatalf("limit detail = %q", d)
	}
	for _, reason := range []string{"error", "timeout"} {
		d := truncatedDetail(reason)
		if d == "" || strings.Contains(d, "Split") || !strings.Contains(d, "Refresh") {
			t.Fatalf("%s detail = %q, want refresh wording, not split", reason, d)
		}
	}
	if truncatedDetail("") != "" {
		t.Fatal("empty reason must have empty detail")
	}
	data, err := json.Marshal(filesListResponse{
		Truncated: true, TruncatedReason: "error",
		TruncatedDetail: truncatedDetail("error"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"truncated_reason":"error"`) ||
		!strings.Contains(string(data), `"truncated":true`) {
		t.Fatalf("envelope = %s", data)
	}
}
