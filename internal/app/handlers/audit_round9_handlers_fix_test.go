package handlers

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xarcvault/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// --- H4: rejected multipart parts are never Close()d unbounded ---

type round9CountingReader struct {
	r io.Reader
	n int64
}

func (c *round9CountingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func round9Multipart(t *testing.T, fieldBytes int) (*multipart.Reader, *round9CountingReader, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.WriteField("note", strings.Repeat("x", fieldBytes)); err != nil {
		t.Fatal(err)
	}
	fw, err := mw.CreateFormFile("file", "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	cr := &round9CountingReader{r: bytes.NewReader(buf.Bytes())}
	return multipart.NewReader(cr, mw.Boundary()), cr, mw.FormDataContentType()
}

func TestRound9DrainPartBoundedNoUnboundedClose(t *testing.T) {
	oldCap, oldTimeout := drainPartCapBytes, drainPartTimeout
	drainPartCapBytes, drainPartTimeout = 1024, 5*time.Second
	t.Cleanup(func() { drainPartCapBytes, drainPartTimeout = oldCap, oldTimeout })

	mr, cr, _ := round9Multipart(t, 1<<20)
	part, err := mr.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if drainPart(http.NewResponseController(rec), part) {
		t.Fatal("drainPart reported EOF for a 1MiB part drained with a 1KiB cap")
	}
	if cr.n > 64<<10 {
		t.Fatalf("drainPart consumed %d bytes, want bounded near the 1KiB cap", cr.n)
	}
}

func TestRound9UploadOversizedFieldAbandonedBounded(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	oldCap, oldTimeout := drainRestCapBytes, drainRestTimeout
	drainRestCapBytes, drainRestTimeout = 4096, 5*time.Second
	t.Cleanup(func() { drainRestCapBytes, drainRestTimeout = oldCap, oldTimeout })

	cfg := testConfig(t)
	_, svc := newFakeUploadDrive(t, 1<<30)
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.WriteField("note", strings.Repeat("x", 1<<20)); err != nil {
		t.Fatal(err)
	}
	fw, _ := mw.CreateFormFile("file", "hello.txt")
	_, _ = fw.Write([]byte("hello"))
	_ = mw.Close()
	cr := &round9CountingReader{r: bytes.NewReader(buf.Bytes())}
	req := httptest.NewRequest("POST", "/api/upload", cr)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.ContentLength = -1

	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "field too large") {
		t.Fatalf("oversized field: got %d (%s), want 400 field too large", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Connection") != "close" {
		t.Fatalf("Connection = %q, want close for abandoned body", rec.Header().Get("Connection"))
	}
	// Field cap read (4KiB) + bounded drain (4KiB) + bufio slack,
	// nowhere near the full 1MiB part an unbounded Close ate.
	if cr.n > 64<<10 {
		t.Fatalf("handler consumed %d bytes of a 1MiB rejected field, want bounded", cr.n)
	}
}

// --- M7: download writes sub-sliced at <=32KiB with progress between ---

// round9BigChunkReader fills every buffer it is given (so the
// copy loop adapts up to its 256KiB class) for 256KiB total.
type round9BigChunkReader struct{ remaining int }

func (r *round9BigChunkReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > r.remaining {
		n = r.remaining
	}
	for i := 0; i < n; i++ {
		p[i] = 'x'
	}
	r.remaining -= n
	return n, nil
}

type round9SliceWriter struct {
	maxWrite int
	writes   int
	total    int
	delay    time.Duration
}

func (w *round9SliceWriter) Write(p []byte) (int, error) {
	if len(p) > w.maxWrite {
		w.maxWrite = len(p)
	}
	w.writes++
	w.total += len(p)
	time.Sleep(w.delay)
	return len(p), nil
}

func TestRound9CopyIdleProgressSubSlices(t *testing.T) {
	dst := &round9SliceWriter{delay: 10 * time.Millisecond}
	progress := 0
	n, err := copyIdleProgress(dst, &round9BigChunkReader{remaining: 256 << 10}, 500*time.Millisecond, func() { progress++ })
	if err != nil {
		t.Fatal(err)
	}
	if n != 256<<10 || dst.total != 256<<10 {
		t.Fatalf("copied %d (writer %d), want 256KiB", n, dst.total)
	}
	if dst.maxWrite > downloadWriteSliceBytes {
		t.Fatalf("max single Write = %d, want <= %d", dst.maxWrite, downloadWriteSliceBytes)
	}
	if dst.writes < 8 {
		t.Fatalf("writes = %d, want the 256KiB chunk sub-sliced", dst.writes)
	}
	if progress < 2 {
		t.Fatalf("progress callbacks = %d, want refreshes between sub-slices", progress)
	}
}

// --- M9: listing budget exhaustion after >=1 page returns partial ---

func TestRound9ListFilesPartialOnBudgetExhaustion(t *testing.T) {
	cfg := testConfig(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pageToken") == "" {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"nextPageToken": "p2",
				"files": []map[string]interface{}{{
					"id": "file1", "name": "a.txt", "mimeType": "text/plain",
					"size": "5", "parents": []string{"abc"}, "trashed": false,
				}},
			})
			return
		}
		// Page 2 stalls past the listing budget.
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		w.WriteHeader(http.StatusInternalServerError)
	})
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"id": "abc", "name": "root", "parents": []string{},
			"trashed": false, "mimeType": drive.FolderMimeType,
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)

	old := listFilesBudget
	listFilesBudget = 400 * time.Millisecond
	t.Cleanup(func() { listFilesBudget = old })

	start := time.Now()
	rec := httptest.NewRecorder()
	ListFiles(cfg, pool).ServeHTTP(rec, httptest.NewRequest("GET", "/api/files", nil))
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("partial listing took %v", elapsed)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("partial listing: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"truncated":true`) || !strings.Contains(body, "file1") {
		t.Fatalf("partial listing body = %s, want file1 + truncated:true", body)
	}
}

// --- M8: degraded surfacing ---

func TestRound9DegradedSurfacing(t *testing.T) {
	data, err := json.Marshal(filesListResponse{
		CurrentFolder: "abc", Files: []fileItem{},
		PoolReloadDegraded: true, ReloadDirty: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"pool_reload_degraded":true`) ||
		!strings.Contains(string(data), `"reload_dirty":true`) {
		t.Fatalf("listing JSON lacks degraded fields: %s", data)
	}
	data, _ = json.Marshal(filesListResponse{CurrentFolder: "abc", Files: []fileItem{}})
	if strings.Contains(string(data), "pool_reload_degraded") {
		t.Fatalf("clean listing JSON carries degraded fields: %s", data)
	}

	// StorageStatus: dirty pool rides headers, body stays an array.
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json"),
		[]byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pool.Load(context.Background()); err == nil {
		t.Fatal("load of corrupt store succeeded")
	}
	if !pool.ReloadDirty() {
		t.Fatal("pool not dirty after corrupt load")
	}
	if !poolScanMayBeTransient(pool) {
		t.Fatal("dirty pool miss not treated as transient (would 404)")
	}
	rec := httptest.NewRecorder()
	StorageStatus(cfg, pool).ServeHTTP(rec, httptest.NewRequest("GET", "/api/storage/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("storage status %d (%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Reload-Dirty") != "true" ||
		rec.Header().Get("X-Storage-Status-Stale") != "true" {
		t.Fatalf("degraded headers missing: dirty=%q stale=%q",
			rec.Header().Get("X-Reload-Dirty"), rec.Header().Get("X-Storage-Status-Stale"))
	}
	if !strings.HasPrefix(strings.TrimSpace(rec.Body.String()), "[") {
		t.Fatalf("storage status body not an array: %s", rec.Body.String())
	}
}

func TestRound9CreateFolderDirtyRetryReloads(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	if err := os.WriteFile(tokensPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pool.Load(context.Background()); err == nil {
		t.Fatal("load of corrupt store succeeded")
	}
	if err := os.WriteFile(tokensPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	CreateFolder(cfg, pool).ServeHTTP(rec, createFolderReq())
	if pool.ReloadDirty() {
		t.Fatal("pool still dirty after CreateFolder: throttled reload did not run")
	}
}

// --- M11: HEAD headers-only + download concurrency cap ---

func round9DownloadPool(t *testing.T) *drive.Pool {
	t.Helper()
	cfg := testConfig(t)
	fake := &auditFakeDrive{
		files: map[string]map[string]interface{}{
			"file1": fileMeta("file1", "hello.txt", "text/plain", 5),
		},
		media: map[string]string{"file1": "hello"},
	}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", newAuditFakeDrive(t, fake))
	drive.ClearFindCache()
	t.Cleanup(drive.ClearFindCache)
	return pool
}

func TestRound9DownloadHeadAndCap(t *testing.T) {
	cfg := testConfig(t)
	pool := round9DownloadPool(t)

	req := downloadReq("file1", "")
	req.Method = http.MethodHead
	rec := httptest.NewRecorder()
	Download(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HEAD body = %q, want empty (no streamed file)", rec.Body.String())
	}
	if rec.Header().Get("Content-Length") != "5" {
		t.Fatalf("HEAD Content-Length = %q, want 5", rec.Header().Get("Content-Length"))
	}

	// Saturate the streaming cap: the next GET sheds with 503.
	for i := 0; i < downloadMaxConcurrent; i++ {
		downloadSem <- struct{}{}
	}
	oldWait := downloadSlotWait
	downloadSlotWait = 50 * time.Millisecond
	t.Cleanup(func() {
		downloadSlotWait = oldWait
		for i := 0; i < downloadMaxConcurrent; i++ {
			<-downloadSem
		}
	})
	rec = httptest.NewRecorder()
	Download(cfg, pool).ServeHTTP(rec, downloadReq("file1", ""))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("saturated download: got %d (%s), want 503", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("saturated download lacks Retry-After")
	}
	// HEAD still answers while the streaming cap is saturated.
	req = downloadReq("file1", "")
	req.Method = http.MethodHead
	rec = httptest.NewRecorder()
	Download(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD under saturation: got %d body=%q", rec.Code, rec.Body.String())
	}
}

// --- M10: gzip cache validation, negative cache, waiter cancel ---

func TestRound9GzipCacheValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.js")
	body1 := strings.Repeat("console.log('one');\n", 4000)
	if err := os.WriteFile(path, []byte(body1), 0o644); err != nil {
		t.Fatal(err)
	}
	info1, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Replace with same-size different content + new mtime: the
	// stale info (old ETag/key) must not validate or cache.
	body2 := strings.Repeat("console.log('two');\n", 4000)
	if len(body1) != len(body2) {
		t.Fatal("test bodies differ in size")
	}
	if err := os.WriteFile(path, []byte(body2), 0o644); err != nil {
		t.Fatal(err)
	}
	newTime := info1.ModTime().Add(2 * time.Second)
	if err := os.Chtimes(path, newTime, newTime); err != nil {
		t.Fatal(err)
	}
	if data, ok := gzippedStatic(path, info1); ok {
		t.Fatalf("stale-info gzip validated (%d bytes): bytes do not match the ETag", len(data))
	}
	key1 := fmt.Sprintf("%s|%d|%d", path, info1.Size(), info1.ModTime().UnixNano())
	gzipCache.mu.Lock()
	_, cached := gzipCache.entries[key1]
	_, negative := gzipCache.negative[key1]
	gzipCache.mu.Unlock()
	if cached {
		t.Fatal("mismatched bytes cached under the stale key")
	}
	if !negative {
		t.Fatal("failed compression not negative-cached")
	}

	// Fresh info compresses and round-trips to the new content.
	info2, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, ok := gzippedStatic(path, info2)
	if !ok {
		t.Fatal("fresh-info gzip failed")
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != body2 {
		t.Fatal("gzipped bytes do not match the file actually read")
	}

	// Truncated under a stale larger info: never cached/served.
	// (A fresh path: info2's key legitimately cache-hits above.)
	path2 := filepath.Join(dir, "other.js")
	if err := os.WriteFile(path2, []byte(body2), 0o644); err != nil {
		t.Fatal(err)
	}
	info3, err := os.Stat(path2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path2, 100); err != nil {
		t.Fatal(err)
	}
	if _, ok := gzippedStatic(path2, info3); ok {
		t.Fatal("truncated file validated against stale info")
	}
}

func TestRound9GzipWaiterContextCancel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.js")
	if err := os.WriteFile(path, []byte(strings.Repeat("x();\n", 1000)), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	key := fmt.Sprintf("%s|%d|%d", path, info.Size(), info.ModTime().UnixNano())
	call := &gzipCall{done: make(chan struct{})}
	gzipCache.mu.Lock()
	gzipCache.inflight[key] = call
	gzipCache.mu.Unlock()
	t.Cleanup(func() {
		gzipCache.mu.Lock()
		delete(gzipCache.inflight, key)
		gzipCache.mu.Unlock()
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan bool, 1)
	go func() {
		_, ok := gzippedStaticCtx(ctx, path, info)
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("cancelled waiter reported success")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled waiter did not return")
	}
}

func TestRound9IfNoneMatchBounded(t *testing.T) {
	req := func(header string) *http.Request {
		r := httptest.NewRequest("GET", "/app.js", nil)
		r.Header.Set("If-None-Match", header)
		return r
	}
	etag := `"abc-123-gzip"`
	if !ifNoneMatch(req(etag), etag) || !ifNoneMatch(req("W/"+etag), etag) ||
		!ifNoneMatch(req(`"other", `+etag), etag) || !ifNoneMatch(req("*"), etag) {
		t.Fatal("matching If-None-Match not detected")
	}
	if ifNoneMatch(req(`"other"`), etag) {
		t.Fatal("non-matching If-None-Match matched")
	}
	// Match past the scan budget: ignored (200), never scanned.
	huge := strings.Repeat(`"x",`, 2000) + etag
	if ifNoneMatch(req(huge), etag) {
		t.Fatal("match past scan budget honoured")
	}
}

// --- M12: statfs outside the global staging mutex ---

func TestRound9DiskStatfsOutsideMutex(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	oldFn := diskFreeBytesFn
	diskFreeBytesFn = func(string) (int64, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return 1 << 40, nil
	}
	t.Cleanup(func() { diskFreeBytesFn = oldFn })

	res := newDiskStagingReservation(t.TempDir())
	defer res.release()
	done := make(chan error, 1)
	go func() { done <- res.grow(1 << 20) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("grow never reached statfs")
	}
	if !diskStagingMu.TryLock() {
		close(release)
		t.Fatal("diskStagingMu held across statfs")
	}
	diskStagingMu.Unlock()
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("grow: %v", err)
	}
}
