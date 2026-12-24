package handlers

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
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

	"github.com/andybalholm/brotli"

	"drivestash/internal/app/drive"
)

// Round 34 H1: the adaptive reverify interval scales with
// measured reverify cost (bounded move-out window), and the
// item trigger fires at low latencies.
func TestRound34ReverifyScheduler(t *testing.T) {
	sch := &deleteReverifyScheduler{lastVerify: time.Now()}
	if sch.interval() != deleteReverifyInterval {
		t.Fatalf("initial interval %v, want %v", sch.interval(), deleteReverifyInterval)
	}
	// 1000 folders at 250ms/32 workers ~= 7.8s reverify cost
	// (per-folder era): interval scales to 2x cost (round 35
	// H3; batch verification made the cost itself ~0.4s, so
	// the interval normally stays at the 2s floor).
	sch.record(7800*time.Millisecond, time.Now())
	// Round 39: interval + reverify cost stays within
	// the move-out cap, so a 7.8s cost leaves a 12.2s
	// interval (not the old 2x-cost 15.6s, whose window
	// was interval+cost=23.4s).
	if got := sch.interval(); got != deleteReverifyMaxInterval-7800*time.Millisecond {
		t.Fatalf("scaled interval %v, want %v", got, deleteReverifyMaxInterval-7800*time.Millisecond)
	}
	// Cost alone past the cap: interval shrinks to the
	// floor; the window is then cost-dominated.
	sch.record(time.Minute, time.Now())
	if got := sch.interval(); got != deleteReverifyInterval {
		t.Fatalf("cost-dominated interval %v, want floor %v", got, deleteReverifyInterval)
	}
	// Item trigger: due after N items even inside interval.
	sch2 := &deleteReverifyScheduler{lastVerify: time.Now(), itemsSince: deleteReverifyItemTrigger}
	if !sch2.due(time.Now()) {
		t.Fatal("item trigger did not make reverify due")
	}
	sch2.itemsSince = 0
	if sch2.due(time.Now()) {
		t.Fatal("reverify due immediately after verify with no items")
	}
}

// Round 34 H1: only ancestors of remaining items are
// re-verified. A wide tree (5000 depth-1 folders, files in
// 3 of them) needs 3 chain GETs, not 5000.
func TestRound34NeededAncestorFolders(t *testing.T) {
	var folders []deleteNode
	byID := map[string]deleteNode{}
	for i := 0; i < 5000; i++ {
		n := deleteNode{id: fmt.Sprintf("f%d", i), parent: "top", depth: 1, isFolder: true}
		folders = append(folders, n)
		byID[n.id] = n
	}
	files := []deleteNode{
		{id: "a", parent: "f1"}, {id: "b", parent: "f2"}, {id: "c", parent: "f2"},
		{id: "d", parent: "top"},
	}
	needed := neededAncestorFolders("top", files, folders, byID)
	if len(needed) != 2 {
		t.Fatalf("needed %d folders, want 2 (f1,f2)", len(needed))
	}
	// Folder phase: remaining depth-1 folders need no chain
	// reverify at all (their own parentage check covers
	// move-out; no ancestor below top gates them).
	if needed := neededAncestorFolders("top", nil, folders, byID); len(needed) != 0 {
		t.Fatalf("folder-phase needed %d, want 0", len(needed))
	}
	// Deep chain: ancestors close upward.
	deep := []deleteNode{
		{id: "d1", parent: "top", isFolder: true},
		{id: "d2", parent: "d1", isFolder: true},
		{id: "d3", parent: "d2", isFolder: true},
	}
	deepByID := map[string]deleteNode{}
	for _, n := range deep {
		deepByID[n.id] = n
	}
	needed = neededAncestorFolders("top",
		[]deleteNode{{id: "x", parent: "d3"}}, deep, deepByID)
	if len(needed) != 3 {
		t.Fatalf("deep needed %d, want 3", len(needed))
	}
}

// Round 34 H2 / round 35 medium: all contents owned by
// pooled B under top owner A, plus a child invisible to A.
// Round 34 kept the folder via the final cross-check;
// round 35 enumerates the top level through every pooled
// account, so the invisible child is enumerated and
// deleted via B -- success, with nothing orphaned.
func TestRound34DeleteCrossCheckAllPooled(t *testing.T) {
	cfg := testConfig(t)
	gone := map[string]bool{}
	treeA := map[string][]map[string]interface{}{
		"fold1": {child("fileB", "text/plain", "b@example.com")},
	}
	treeB := map[string][]map[string]interface{}{
		"fold1": {
			child("fileB", "text/plain", "b@example.com"),
			child("fileHidden", "text/plain", "b@example.com"),
		},
	}
	fakeA := &fakeDeleteDrive{children: treeA, gone: gone}
	fakeB := &fakeDeleteDrive{children: treeB, gone: gone}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	pool.SetClient("b@example.com", fakeB.service(t))

	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svcA))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d (%s), want 200 (hidden top child deleted via owner)", rec.Code, rec.Body.String())
	}
	deleted := map[string]bool{}
	for _, id := range append(fakeA.deleted, fakeB.deleted...) {
		deleted[id] = true
	}
	for _, id := range []string{"fileB", "fileHidden", "fold1"} {
		if !deleted[id] {
			t.Fatalf("%s not deleted (A=%v B=%v)", id, fakeA.deleted, fakeB.deleted)
		}
	}
}

// Round 34 enumeration union: a B-owned subfolder whose
// children are asymmetrically visible (one only to A, one
// only to B) must enumerate BOTH.
func TestRound34DeleteEnumerationUnion(t *testing.T) {
	cfg := testConfig(t)
	gone := map[string]bool{}
	treeA := map[string][]map[string]interface{}{
		"fold1": {child("sub1", drive.FolderMimeType, "b@example.com")},
		"sub1":  {child("fileAonly", "text/plain", "a@example.com")},
	}
	treeB := map[string][]map[string]interface{}{
		"fold1": {child("sub1", drive.FolderMimeType, "b@example.com")},
		"sub1":  {child("fileBonly", "text/plain", "b@example.com")},
	}
	fakeA := &fakeDeleteDrive{children: treeA, gone: gone}
	fakeB := &fakeDeleteDrive{children: treeB, gone: gone}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	pool.SetClient("b@example.com", fakeB.service(t))

	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svcA))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	deleted := map[string]bool{}
	for _, id := range append(fakeA.deleted, fakeB.deleted...) {
		deleted[id] = true
	}
	for _, id := range []string{"fileAonly", "fileBonly", "sub1", "fold1"} {
		if !deleted[id] {
			t.Fatalf("%s not deleted (A=%v B=%v)", id, fakeA.deleted, fakeB.deleted)
		}
	}
}

// Round 34 brotli: negotiation, ETag per encoding, fallback,
// Range/HEAD/304 handling.
func TestRound34BrotliStatic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.js")
	content := []byte(strings.Repeat("function panel(){return 42;}\n", 4000))
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	serve := func(method, acceptEncoding, rangeHdr, inm string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/app.js?v=1", nil)
		if acceptEncoding != "" {
			req.Header.Set("Accept-Encoding", acceptEncoding)
		}
		if rangeHdr != "" {
			req.Header.Set("Range", rangeHdr)
		}
		if inm != "" {
			req.Header.Set("If-None-Match", inm)
		}
		rec := httptest.NewRecorder()
		serveStaticFile(rec, req, path, assetCacheControl(req))
		return rec
	}

	// Cold load: brotli is preferred on tie, but a cold
	// quality-11 compression must not block the request
	// when gzip is also accepted -- gzip serves now, brotli
	// finishes in the background for the next request.
	rec := serve("GET", "gzip, deflate, br", "", "")
	if rec.Code != 200 || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("cold: code=%d enc=%q, want 200 gzip (br deferred)",
			rec.Code, rec.Header().Get("Content-Encoding"))
	}
	// Strong ETag is content-derived: SHA-256 prefix of the
	// asset bytes plus the variant suffix, not size+mtime.
	sum := sha256.Sum256(content)
	wantGzipETag := `"` + hex.EncodeToString(sum[:])[:32] + `-gzip"`
	if etag := rec.Header().Get("ETag"); etag != wantGzipETag {
		t.Fatalf("gzip ETag %q, want content-hash %q", etag, wantGzipETag)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, ok := compressedVariantCached(path, info, "br"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background brotli never landed in cache")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Warm: brotli preferred on tie, decodes to the asset,
	// ETag -br.
	rec = serve("GET", "gzip, deflate, br", "", "")
	if rec.Code != 200 || rec.Header().Get("Content-Encoding") != "br" {
		t.Fatalf("br: code=%d enc=%q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	decoded, err := io.ReadAll(brotli.NewReader(bytes.NewReader(rec.Body.Bytes())))
	if err != nil || !bytes.Equal(decoded, content) {
		t.Fatalf("br body does not decode to asset: %v", err)
	}
	brETag := rec.Header().Get("ETag")
	if !strings.HasSuffix(strings.TrimSuffix(brETag, `"`), "-br") {
		t.Fatalf("br ETag %q lacks -br suffix", brETag)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Fatalf("versioned Cache-Control %q, want immutable", cc)
	}
	if v := rec.Header().Get("Vary"); !strings.Contains(v, "Accept-Encoding") {
		t.Fatalf("Vary %q lacks Accept-Encoding", v)
	}
	brLen := rec.Body.Len()

	// 304 on the br ETag.
	if rec := serve("GET", "br", "", brETag); rec.Code != http.StatusNotModified {
		t.Fatalf("INM br: code=%d, want 304", rec.Code)
	}
	// Gzip-only client gets gzip with its own ETag, larger
	// than brotli for this asset.
	rec = serve("GET", "gzip", "", "")
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip: enc=%q", rec.Header().Get("Content-Encoding"))
	}
	gz, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err = io.ReadAll(gz)
	if err != nil || !bytes.Equal(decoded, content) {
		t.Fatalf("gzip body does not decode to asset: %v", err)
	}
	if rec.Body.Len() <= brLen {
		t.Fatalf("gzip %d bytes not larger than brotli %d for repetitive JS", rec.Body.Len(), brLen)
	}
	// br refused, gzip accepted -> gzip. Both refused -> identity.
	if rec := serve("GET", "br;q=0, gzip", "", ""); rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("br;q=0: enc=%q, want gzip", rec.Header().Get("Content-Encoding"))
	}
	rec = serve("GET", "br;q=0, gzip;q=0", "", "")
	if rec.Header().Get("Content-Encoding") != "" || !bytes.Equal(rec.Body.Bytes(), content) {
		t.Fatal("identity fallback broken")
	}
	// Higher-q gzip beats lower-q br.
	if rec := serve("GET", "br;q=0.1, gzip;q=1", "", ""); rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("q preference: enc=%q, want gzip", rec.Header().Get("Content-Encoding"))
	}
	// Range stays plain 206.
	rec = serve("GET", "br", "bytes=0-9", "")
	if rec.Code != http.StatusPartialContent || rec.Header().Get("Content-Encoding") != "" ||
		!bytes.Equal(rec.Body.Bytes(), content[:10]) {
		t.Fatalf("range: code=%d enc=%q body=%q", rec.Code, rec.Header().Get("Content-Encoding"), rec.Body.Bytes())
	}
	// HEAD: br headers, no body, correct length.
	rec = serve("HEAD", "br", "", "")
	if rec.Header().Get("Content-Encoding") != "br" || rec.Body.Len() != 0 ||
		rec.Header().Get("Content-Length") != fmt.Sprint(brLen) {
		t.Fatalf("HEAD br: enc=%q len=%q body=%d", rec.Header().Get("Content-Encoding"),
			rec.Header().Get("Content-Length"), rec.Body.Len())
	}
}

// Round 34: touchReader grace ticker touches during a chunk
// transfer and stops on Close.
func TestRound34TouchReaderGrace(t *testing.T) {
	oldGrace, oldEvery := uploadChunkTransferGrace, uploadChunkGraceTouchEvery
	uploadChunkTransferGrace, uploadChunkGraceTouchEvery = time.Second, 5*time.Millisecond
	defer func() { uploadChunkTransferGrace, uploadChunkGraceTouchEvery = oldGrace, oldEvery }()

	var touches atomic.Int64
	tr := &touchReader{
		r:         bytes.NewReader(make([]byte, 64)),
		touch:     func() { touches.Add(1) },
		chunkSize: 16,
	}
	buf := make([]byte, 16)
	if _, err := tr.Read(buf); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for touches.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if touches.Load() < 3 {
		t.Fatalf("grace touches = %d, want >=3 during transfer", touches.Load())
	}
	tr.Close()
	after := touches.Load()
	time.Sleep(30 * time.Millisecond)
	if touches.Load() != after {
		t.Fatal("grace ticker kept touching after Close")
	}
}

// Round 34 low: password minimum counts runes, not bytes.
func TestRound34PasswordMinimumRunes(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	// 11 runes / 22 bytes: byte-counting accepted this.
	body := settingsPayload(cfg, map[string]string{
		"admin_password": strings.Repeat("é", 11)})
	rec := postSettings(cfg, pool, body, testAdminPassword, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("11-rune password: got %d (%s), want 400", rec.Code, rec.Body.String())
	}
	body = settingsPayload(cfg, map[string]string{
		"admin_password": strings.Repeat("é", 12)})
	if rec := postSettings(cfg, pool, body, testAdminPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("12-rune password: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
}
