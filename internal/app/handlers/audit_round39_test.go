package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// Round 39 M1: re-probe is priced from verdict age since
// verify (not folder-phase start), final cross-check at
// job granularity, expiry past cannotSeeCacheTTL priced,
// and a re-probe that proves seeable unmarks the verdict.
func TestRound39EstimateReprobeAgeJobWallExpiryUnmark(t *testing.T) {
	// Audit example shape: 2000 folders / 12 accounts.
	// The old model priced re-probe at zero (folder phase
	// alone fit inside 90s) while verify+cross-check had
	// already aged every verdict past the final TTL.
	est := deletePhaseEstimateForDensity(0, 2000, 12, 2, 1, 1, 0)
	if est.verdictAgeAtFolder < cannotSeeFinalTTL {
		t.Fatalf("verdictAgeAtFolder=%v, want >= %v", est.verdictAgeAtFolder, cannotSeeFinalTTL)
	}
	if est.reprobeCalls == 0 {
		t.Fatal("reprobeCalls=0 for aged verdicts, want priced")
	}
	// Job granularity: barrier waves cost more wall than
	// calls/workers continuous division.
	continuous := time.Duration(est.finalCrossCalls) * deleteModelCallLatency / time.Duration(deleteParallelism)
	if est.finalCrossEst <= continuous {
		t.Fatalf("finalCrossEst=%v <= continuous %v: job granularity not priced", est.finalCrossEst, continuous)
	}
	// Expiry: a projection past cannotSeeCacheTTL pays
	// the general-pass fallback extra again.
	big := deletePhaseEstimateForDensity(0, 5000, 12, 12, 2, 1, 0) // round 40: depth-1 has no needed ancestors, no expiry term
	if big.est <= cannotSeeCacheTTL {
		t.Fatalf("big est=%v, scenario does not cross cache TTL", big.est)
	}
	if big.expiryCalls == 0 {
		t.Fatal("expiryCalls=0 past cannotSeeCacheTTL, want priced")
	}
	// Unmark: re-probe success drops the stale verdict.
	cfg := testConfig(t)
	pool := drive.NewPool(cfg)
	fake := &fakeDeleteDrive{children: map[string][]map[string]interface{}{}, gone: map[string]bool{}}
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	cache := newCannotSeeCache()
	cache.noteCannotSee(svc, "sub1")
	cache.mu.Lock()
	cache.bySvc[svc]["sub1"] = time.Now().Add(-cannotSeeFinalTTL - time.Second)
	cache.mu.Unlock()
	if !cache.hasAgedVerdict([]string{"sub1"}) {
		t.Fatal("aged verdict not detected")
	}
	cache.noteBatchSuccess(svc, []string{"sub1"})
	if cache.hasAgedVerdict([]string{"sub1"}) {
		t.Fatal("verdict not unmarked after re-probe proved seeable")
	}
	if got := cache.filterFinal(svc, []string{"sub1"}); len(got) != 1 {
		t.Fatalf("filterFinal after unmark=%v, want [sub1]", got)
	}
}

// Round 39 M2: sparse fallback density prices near batch
// cost instead of full worst case, and measured latency
// is actual per-call duration (real concurrency), not
// elapsed x 32 / calls.
func TestRound39EstimateSparseDensityAndMeasuredLatency(t *testing.T) {
	worst := deletePhaseEstimateForDensity(0, 7000, 12, 2, 1, 1, 0)
	sparse := deletePhaseEstimateForDensity(0, 7000, 12, 2, 1, 0.001, 0)
	if sparse.est >= worst.est/2 {
		t.Fatalf("sparse est=%v not << worst %v", sparse.est, worst.est)
	}
	if sparse.est >= deleteOverallTimeout {
		t.Fatalf("sparse est=%v still refuses a tree that fits", sparse.est)
	}
	if got := chunkFallbackCalls(7000, crossCheckChunkFolders, 0); got != 280 {
		t.Fatalf("chunkFallbackCalls density0=%d, want 280 batch chunks", got)
	}
	if got := chunkFallbackCalls(7000, crossCheckChunkFolders, 1); got != 7000 {
		t.Fatalf("chunkFallbackCalls density1=%d, want 7000", got)
	}
	// Density from distinct probed pairs, smoothed.
	cfg := testConfig(t)
	pool := drive.NewPool(cfg)
	fake := &fakeDeleteDrive{children: map[string][]map[string]interface{}{}, gone: map[string]bool{}}
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	cache := newCannotSeeCache()
	ids := make([]string, 0, 1000)
	for i := 0; i < 1000; i++ {
		ids = append(ids, fmt.Sprintf("f%d", i))
	}
	cache.noteBatchSuccess(svc, ids)
	cache.noteCannotSee(svc, "f0")
	// Repeat passes must not dilute the density.
	cache.noteBatchSuccess(svc, ids[1:])
	d, ok := cache.density()
	if !ok || d > 0.01 {
		t.Fatalf("density=%v ok=%v, want sparse", d, ok)
	}
	// Measured latency: total call duration / calls.
	counter := &deleteListCallCounter{}
	counter.n.Store(100)
	counter.totalNanos.Store(int64(100 * 50 * time.Millisecond))
	// Round 40: measured latency is the successful-call
	// sample; seed it too.
	counter.okN.Store(100)
	counter.okNanos.Store(int64(100 * 50 * time.Millisecond))
	if got := counter.measuredLatency(); got != 50*time.Millisecond {
		t.Fatalf("measuredLatency=%v, want 50ms", got)
	}
}

// Round 39 M3: scaleDown floors at 0.25, scales only the
// listing component, and needs a real sample.
func TestRound39ScaleDownBoundedListingOnly(t *testing.T) {
	if deleteEstimateMinListSample < 256 {
		t.Fatalf("min list sample=%d, want >=256", deleteEstimateMinListSample)
	}
	est := deletePhaseEstimateForDensity(1000, 1000, 12, 2, 100, 1, 0)
	nonListing, serial, listing := est.nonListingEst, est.serialEst, est.listingEst
	est.scaleDown(time.Millisecond) // rebound-fast sample
	if est.nonListingEst != nonListing || est.serialEst != serial {
		t.Fatal("scaleDown scaled non-listing/serial components")
	}
	if est.listingEst < listing/4-time.Millisecond {
		t.Fatalf("listing scaled to %v, below 0.25 floor of %v", est.listingEst, listing)
	}
	if est.est != est.nonListingEst+est.listingEst+est.serialEst {
		t.Fatal("est does not recompose from components after scaleDown")
	}
	// A raw-est tree that cannot fit must not be shrunk
	// into the budget by one fast burst alone when the
	// non-listing+serial floor already exceeds it.
	deep := deletePhaseEstimateForDensity(0, 1275, 1, 1, 255, 1, 0)
	deep.scaleDown(time.Millisecond)
	if deep.est < deep.serialEst {
		t.Fatal("scaleDown shrank below the serial floor")
	}
}

// Round 39 M4: a skipped multi-parent folder stays in
// enumeratedIDs, so its in-tree parent's final
// cross-check / empty-check does not report it as an
// outside child and fail every retry.
func TestRound39SkippedMultiParentStaysAllowed(t *testing.T) {
	old := deleteSubBatchSize
	deleteSubBatchSize = 1
	defer func() { deleteSubBatchSize = old }()

	cfg := testConfig(t)
	gone := map[string]bool{}
	tree := map[string][]map[string]interface{}{
		"fold1": {
			child("parP", drive.FolderMimeType, "a@example.com"),
			child("parA", drive.FolderMimeType, "a@example.com"),
			child("parY", drive.FolderMimeType, "a@example.com"),
		},
		"parP":  {child("nodeX", drive.FolderMimeType, "a@example.com")},
		"parA":  {child("nodeX", drive.FolderMimeType, "a@example.com")},
		"parY":  {child("nodeZ", drive.FolderMimeType, "a@example.com")},
		"nodeZ": {child("nodeD", drive.FolderMimeType, "a@example.com")},
		"nodeX": {}, "nodeD": {},
	}
	fake := &fakeDeleteDrive{children: tree, gone: gone,
		movedOut: map[string][]string{}}
	stage := 0
	fake.deleteHook = func(id string) {
		if id != "nodeD" {
			return
		}
		fake.mu.Lock()
		// X leaves the tree before its sub-batch: skipped.
		fake.movedOut["nodeX"] = []string{"outside"}
		stage = 1
		fake.mu.Unlock()
	}
	fake.listHook = func(parent string) {
		if parent != "parP" {
			return
		}
		fake.mu.Lock()
		if stage == 1 {
			// X is (again) listed under its in-tree
			// parent P, which the owner listing had not
			// reported when X was skipped.
			fake.movedOut["nodeX"] = []string{"parP", "outside"}
			stage = 2
		}
		fake.mu.Unlock()
	}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svc))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d (%s), want 200 with X preserved, P/top deleted", rec.Code, rec.Body.String())
	}
	for _, id := range fake.deleted {
		if id == "nodeX" {
			t.Fatalf("skipped multi-parent X deleted (deleted %v)", fake.deleted)
		}
	}
	foundP, foundTop := false, false
	for _, id := range fake.deleted {
		foundP = foundP || id == "parP"
		foundTop = foundTop || id == "fold1"
	}
	if !foundP || !foundTop {
		t.Fatalf("deleted %v, want parP and fold1 deleted", fake.deleted)
	}
	if !strings.Contains(rec.Body.String(), `"skipped":1`) {
		t.Fatalf("body %s, want skipped:1", rec.Body.String())
	}
}

// Round 39 M5: re-probe sub-batch shrinks to one worker
// wave of final-cross-check jobs.
func TestRound39ReprobeSubBatchShrinks(t *testing.T) {
	if got := reprobeSubBatchSize(12); got != 50 {
		t.Fatalf("reprobeSubBatchSize(12)=%d, want 50 (2 chunks x 12 <= 32 jobs)", got)
	}
	if got := reprobeSubBatchSize(1); got != deleteSubBatchSize {
		t.Fatalf("reprobeSubBatchSize(1)=%d, want full %d", got, deleteSubBatchSize)
	}
	if got := reprobeSubBatchSize(100); got != crossCheckChunkFolders {
		t.Fatalf("reprobeSubBatchSize(100)=%d, want one chunk %d", got, crossCheckChunkFolders)
	}
	for _, accounts := range []int{2, 4, 8, 12, 16, 32} {
		jobs := accounts * ceilDiv(reprobeSubBatchSize(accounts), crossCheckChunkFolders)
		if jobs > deleteParallelism {
			t.Fatalf("accounts=%d final jobs=%d exceeds one wave", accounts, jobs)
		}
	}
}

// Round 39 M6: pace from the last narrow level, width>=5
// covered, tooDeep by serial dominance not depth>=256.
func TestRound39DepthPaceAndTooDeep(t *testing.T) {
	// Width-5 depth-255 at 2s latency: serial reserve
	// 255x6x2s far exceeds the overall budget.
	if !deletePaceTooDeep(255, 2*time.Second, 1, deleteOverallTimeout) {
		t.Fatal("depth255/2s pace not too deep")
	}
	// Wide early level: 8s wall over 32 waves is 250ms
	// per call; depth 256 reserve fits a 10m remainder.
	if deletePaceTooDeep(256, 8*time.Second, 32, 10*time.Minute) {
		t.Fatal("wide-level pace false-aborted a fitting tree")
	}
	est := deletePhaseEstimateForDensity(0, 1275, 1, 1, 255, 1, 0)
	if !est.tooDeep() {
		t.Fatalf("depth255 serial-dominant est not tooDeep (serial=%v est=%v)", est.serialEst, est.est)
	}
	wide := deletePhaseEstimateForDensity(0, 5000, 1, 1, 2, 1, 0)
	if wide.tooDeep() {
		t.Fatal("wide shallow tree classified tooDeep")
	}
}

// Round 39 M7: a retry whose filtered id set shrank must
// not reuse the previous query's resume page token.
func TestRound39ResumeTokenResetOnQueryChange(t *testing.T) {
	oldBackoff := deleteRetryBackoff
	deleteRetryBackoff = time.Millisecond
	defer func() { deleteRetryBackoff = oldBackoff }()

	var mu sync.Mutex
	aQueries := 0
	var aTokens []string
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		parents := parseParentsQuery(r.URL.Query().Get("q"))
		token := r.URL.Query().Get("pageToken")
		writeErrJSON := func(code int, reason string) {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": code, "message": "x",
					"errors": []map[string]interface{}{{"reason": reason, "message": "x"}}},
			})
		}
		switch {
		case len(parents) == 1 && parents[0] == "fold1":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"files": []map[string]interface{}{
				child("nodeB", drive.FolderMimeType, "a@example.com"),
				child("nodeA", drive.FolderMimeType, "a@example.com"),
			}})
		case len(parents) == 2 && token == "":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"files": []map[string]interface{}{}, "nextPageToken": "tok1"})
		case len(parents) == 2 && token == "tok1":
			writeErrJSON(403, "insufficientFilePermissions")
		case len(parents) == 1 && parents[0] == "nodeB":
			writeErrJSON(403, "insufficientFilePermissions")
		case len(parents) == 1 && parents[0] == "nodeA":
			mu.Lock()
			aQueries++
			aTokens = append(aTokens, token)
			n := aQueries
			mu.Unlock()
			if n == 1 {
				writeErrJSON(500, "backendError")
				return
			}
			if token != "" {
				// Stale token against the shrunken query.
				writeErrJSON(400, "invalidPageToken")
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"files": []map[string]interface{}{}})
		default:
			writeErrJSON(400, "badRequest")
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	cache := newCannotSeeCache()
	nodes, err := enumerateDescendantsSvcCache(context.Background(), svc, "fold1", nil, nil, cache)
	if err != nil {
		t.Fatalf("enumeration err=%v, want success after token reset", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("nodes=%v, want nodeB+nodeA", nodes)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(aTokens) != 2 || aTokens[1] != "" {
		t.Fatalf("nodeA query tokens=%q, want second (shrunken query) token empty", aTokens)
	}
}

// Round 39 lows: scheduler window, classification,
// static plain-fallback 412, per-request compression
// deadline, peek complete body, twin tombstone eviction.
func TestRound39Lows(t *testing.T) {
	now := time.Now()
	sch := &deleteReverifyScheduler{lastVerify: now, lastCost: 15 * time.Second}
	if iv := sch.interval(); iv > 5*time.Second {
		t.Fatalf("interval=%v with 15s reverify cost, want shrunk so interval+cost <= cap", iv)
	}
	sch2 := &deleteReverifyScheduler{lastVerify: now.Add(-8 * time.Second), lastCost: 10 * time.Second}
	if sch2.due(now) {
		t.Fatal("scheduler due early in scenario")
	}
	if !sch2.dueWithin(now, 5*time.Second) {
		t.Fatal("dueWithin did not pull reverify before straddling sub-batch")
	}
	// Classification via overall ctx.
	expired, cancel := context.WithDeadline(context.Background(), now.Add(-time.Second))
	defer cancel()
	cache := newCannotSeeCache()
	if got := deleteFailureStatus(expired, cache, deletePhaseEstimate{}); got != http.StatusBadGateway {
		t.Fatalf("expired without fallback=%d, want 502", got)
	}
	cache.noteFallback()
	if got := deleteFailureStatus(expired, cache, deletePhaseEstimate{}); got != http.StatusRequestEntityTooLarge {
		t.Fatalf("expired with fallback=%d, want 413", got)
	}
	deep := deletePhaseEstimateForDensity(0, 1275, 1, 1, 255, 1, 0)
	if got := deleteFailureStatus(expired, newCannotSeeCache(), deep); got != http.StatusRequestEntityTooLarge {
		t.Fatalf("expired tooDeep=%d, want 413", got)
	}
	if got := deleteFailureStatus(context.Background(), cache, deep); got != http.StatusBadGateway {
		t.Fatalf("live ctx=%d, want 502", got)
	}

	// Static plain-fallback 412 strips ETag/immutable:
	// incompressible asset, POST + If-None-Match plain.
	dir := t.TempDir()
	path := filepath.Join(dir, "app.js")
	var raw []byte
	for i := 0; len(raw) < 8192; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("block-%d", i)))
		raw = append(raw, sum[:]...)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, enc := range []string{"br", "gzip"} {
		gzipCache.evict(compressedCacheKeyFor(path, info, enc))
		defer gzipCache.evict(compressedCacheKeyFor(path, info, enc))
	}
	plainReq := httptest.NewRequest("GET", "/app.js", nil)
	plainRec := httptest.NewRecorder()
	serveStaticFile(plainRec, plainReq, path, "public, max-age=3600")
	plainETag := plainRec.Header().Get("ETag")
	req := httptest.NewRequest("POST", "/app.js?v=1", nil)
	req.Header.Set("Accept-Encoding", "br, gzip")
	req.Header.Set("If-None-Match", plainETag)
	rec := httptest.NewRecorder()
	serveStaticFile(rec, req, path, "private, max-age=31536000, immutable")
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("plain-fallback INM POST code=%d, want 412", rec.Code)
	}
	if rec.Header().Get("ETag") != "" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("plain-fallback 412 headers ETag=%q CC=%q, want stripped/no-store",
			rec.Header().Get("ETag"), rec.Header().Get("Cache-Control"))
	}
	// Per-request compression deadline: past deadline on a
	// cold asset waits no more; cache hits still serve.
	coldPath := filepath.Join(dir, "cold.js")
	if err := os.WriteFile(coldPath, []byte(strings.Repeat("function x(){return 1;}\n", 2000)), 0o644); err != nil {
		t.Fatal(err)
	}
	coldInfo, _ := os.Stat(coldPath)
	coldKey := compressedCacheKeyFor(coldPath, coldInfo, "gzip")
	gzipCache.evict(coldKey)
	defer gzipCache.evict(coldKey)
	if _, ok := compressedStaticCtxDeadline(context.Background(), coldPath, coldInfo, "gzip", now.Add(-time.Second)); ok {
		t.Fatal("past per-request deadline still compressed/waited")
	}
	if _, ok := compressedStaticCtx(context.Background(), coldPath, coldInfo, "gzip"); !ok {
		t.Fatal("cold compression failed in scenario")
	}
	if _, ok := compressedStaticCtxDeadline(context.Background(), coldPath, coldInfo, "gzip", now.Add(-time.Second)); !ok {
		t.Fatal("cache hit refused after per-request deadline")
	}

	// Peek: complete body arriving as the timer fires is
	// not rejected.
	oldTotal := downloadPeekTotalTimeout
	downloadPeekTotalTimeout = time.Millisecond
	defer func() { downloadPeekTotalTimeout = oldTotal }()
	body := &slowEOFReader{data: []byte("hello"), delay: 10 * time.Millisecond}
	n, perr := peekDownloadBody(body, make([]byte, 64), 5, time.Second, func() {})
	if n != 5 || perr != io.EOF {
		t.Fatalf("peek complete body n=%d err=%v, want 5/EOF", n, perr)
	}

	// Twin tombstone: young tombstones are not evicted
	// when the registry is full.
	uploadTwinRegistry.Lock()
	saved := uploadTwinRegistry.byKey
	uploadTwinRegistry.byKey = map[uploadTwinKey]*uploadTwinEntry{}
	uploadTwinRegistry.Unlock()
	oldMax := uploadTwinRegistryMax
	uploadTwinRegistryMax = 2
	defer func() {
		uploadTwinRegistryMax = oldMax
		uploadTwinRegistry.Lock()
		uploadTwinRegistry.byKey = saved
		uploadTwinRegistry.Unlock()
		resetUploadTwinOverflowForTest()
	}()
	h1 := acquireUploadTwin("foldT39", "a.txt")
	h1.Release()
	h2 := acquireUploadTwin("foldT39", "b.txt")
	h2.Release()
	h3 := acquireUploadTwin("foldT39", "c.txt")
	defer h3.Release()
	uploadTwinRegistry.Lock()
	_, hasA := uploadTwinRegistry.byKey[uploadTwinKey{"foldT39", "a.txt"}]
	_, hasB := uploadTwinRegistry.byKey[uploadTwinKey{"foldT39", "b.txt"}]
	uploadTwinRegistry.Unlock()
	if !hasA || !hasB {
		t.Fatal("young twin tombstone evicted before TTL when registry full")
	}
	// Successor inside the tombstone window still poisoned.
	succ := acquireUploadTwin("foldT39", "a.txt")
	defer succ.Release()
	if !succ.Overlapped() {
		t.Fatal("successor inside young tombstone not poisoned")
	}
}

type slowEOFReader struct {
	data  []byte
	delay time.Duration
	done  bool
}

func (r *slowEOFReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	time.Sleep(r.delay)
	return copy(p, r.data), io.EOF
}
