package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/drive"

	"google.golang.org/api/googleapi"
)

// Round 38 M1: the delete-phase ctx is the overall
// deadline from the start. A high-latency tree whose
// pre-checks exceed the estimate-derived phase deadline
// (shrunk here via the slack/floor vars) but fit the
// overall budget must succeed; the old phase ctx
// expired during the cross-check and the extension only
// ran after it.
func TestRound38PhaseCtxIsOverallDeadline(t *testing.T) {
	oldSlack, oldFloor := deletePhaseEstimateSlack, folderDeleteTimeout
	deletePhaseEstimateSlack, folderDeleteTimeout = 0, 10*time.Millisecond
	defer func() {
		deletePhaseEstimateSlack, folderDeleteTimeout = oldSlack, oldFloor
	}()

	cfg := testConfig(t)
	gone := map[string]bool{}
	treeA := map[string][]map[string]interface{}{"fold1": {}}
	cannotSee := map[string]bool{}
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("sub%d", i)
		treeA["fold1"] = append(treeA["fold1"],
			child(id, drive.FolderMimeType, "a@example.com"))
		treeA[id] = []map[string]interface{}{}
		cannotSee[id] = true
	}
	fakeA := &fakeDeleteDrive{children: treeA, gone: gone,
		listDelay: 200 * time.Millisecond}
	fakeB := &fakeDeleteDrive{
		children:         map[string][]map[string]interface{}{},
		gone:             gone,
		cannotSeeParents: cannotSee,
		listDelay:        200 * time.Millisecond,
	}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	pool.SetClient("b@example.com", fakeB.service(t))

	// The estimate-derived phase deadline for this tree
	// is far below the actual cross-check latency
	// (per-folder fallback through B at 200ms/call).
	est := deletePhaseEstimateFor(0, 10, 2, 1)
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	start := time.Now()
	deleteFolderTreeDeadline(cfg, pool, rec, req, "fold1",
		round12Found(pool, svcA), time.Now().Add(30*time.Second))
	elapsed := time.Since(start)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d (%s), want 200 within overall budget",
			rec.Code, rec.Body.String())
	}
	if elapsed <= est.deadline {
		t.Fatalf("elapsed %v <= estimate deadline %v: scenario does not discriminate",
			elapsed, est.deadline)
	}
	if len(fakeA.deleted) != 11 {
		t.Fatalf("deleted %v, want 10 subfolders + top", fakeA.deleted)
	}
}

// Round 38 M2: multi-parent B whose only fresh parent is
// A, where A moved out and was skipped in an earlier
// folder sub-batch. The stale treeFolders set previously
// still contained A, so B was deleted from its new home
// under A. Rebuilding the delete set after each
// sub-batch preserves both.
func TestRound38MultiParentMovedOutSubBatch(t *testing.T) {
	old := deleteSubBatchSize
	deleteSubBatchSize = 1
	defer func() { deleteSubBatchSize = old }()

	cfg := testConfig(t)
	gone := map[string]bool{}
	tree := map[string][]map[string]interface{}{
		"fold1": {
			child("mid", drive.FolderMimeType, "a@example.com"),
			child("nodeB", drive.FolderMimeType, "a@example.com"),
			child("x", drive.FolderMimeType, "a@example.com"),
		},
		"mid":   {child("nodeA", drive.FolderMimeType, "a@example.com")},
		"nodeA": {child("nodeB", drive.FolderMimeType, "a@example.com")},
		"nodeB": {},
		"x":     {child("y", drive.FolderMimeType, "a@example.com")},
		"y":     {child("deepD", drive.FolderMimeType, "a@example.com")},
		"deepD": {},
	}
	fakeA := &fakeDeleteDrive{children: tree, gone: gone,
		movedOut: map[string][]string{}}
	// The deepest folder deletes first; that is when A
	// moves out (taking B's only remaining parent link
	// with it), after every pre-check has passed.
	fakeA.deleteHook = func(id string) {
		if id != "deepD" {
			return
		}
		fakeA.mu.Lock()
		fakeA.movedOut["nodeA"] = []string{"outside"}
		fakeA.movedOut["nodeB"] = []string{"nodeA"}
		fakeA.mu.Unlock()
	}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)

	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svcA))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d (%s), want 200 with A/B preserved",
			rec.Code, rec.Body.String())
	}
	for _, id := range fakeA.deleted {
		if id == "nodeA" || id == "nodeB" {
			t.Fatalf("%s deleted from its new home (deleted %v)",
				id, fakeA.deleted)
		}
	}
	if !strings.Contains(rec.Body.String(), `"skipped":2`) {
		t.Fatalf("body %s, want skipped:2 for A and B", rec.Body.String())
	}
}

// Round 38 M3: sharing changes mid-delete. B proved
// cannot-see for both subfolders in the pre-check; after
// the first sub-batch deletes, the second subfolder is
// shared with B and gains a child only B can see. The
// final cross-check must re-probe the aged cannot-see
// verdict (TTL shrunk to zero here) and block, instead
// of filtering B out and orphaning the hidden child.
func TestRound38SharingChangeMidDelete(t *testing.T) {
	oldBatch, oldTTL := deleteSubBatchSize, cannotSeeFinalTTL
	deleteSubBatchSize, cannotSeeFinalTTL = 1, 0
	defer func() {
		deleteSubBatchSize, cannotSeeFinalTTL = oldBatch, oldTTL
	}()

	cfg := testConfig(t)
	gone := map[string]bool{}
	treeA := map[string][]map[string]interface{}{
		"fold1": {
			child("sub1", drive.FolderMimeType, "a@example.com"),
			child("sub2", drive.FolderMimeType, "a@example.com"),
		},
		"sub1": {}, "sub2": {},
	}
	treeB := map[string][]map[string]interface{}{"sub1": {}, "sub2": {}}
	fakeA := &fakeDeleteDrive{children: treeA, gone: gone}
	fakeB := &fakeDeleteDrive{children: treeB, gone: gone,
		cannotSeeParents: map[string]bool{"sub1": true, "sub2": true}}
	fakeA.deleteHook = func(id string) {
		other := ""
		if id == "sub1" {
			other = "sub2"
		} else if id == "sub2" {
			other = "sub1"
		} else {
			return
		}
		fakeB.mu.Lock()
		delete(fakeB.cannotSeeParents, other)
		fakeB.children[other] = append(fakeB.children[other],
			child("hidden", "text/plain", "b@example.com"))
		fakeB.mu.Unlock()
	}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	pool.SetClient("b@example.com", fakeB.service(t))

	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svcA))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("got %d (%s), want 502 partial (hidden child blocks)",
			rec.Code, rec.Body.String())
	}
	subDeleted := 0
	for _, id := range fakeA.deleted {
		if id == "fold1" {
			t.Fatalf("top deleted around hidden child (deleted %v)", fakeA.deleted)
		}
		if id == "sub1" || id == "sub2" {
			subDeleted++
		}
	}
	if subDeleted != 1 {
		t.Fatalf("subfolders deleted=%d (%v), want exactly 1",
			subDeleted, fakeA.deleted)
	}
}

// Round 38 M3 unit: cannot-see verdicts age out of the
// final filter long before the general filter.
func TestRound38CannotSeeCacheTTL(t *testing.T) {
	cfg := testConfig(t)
	pool := drive.NewPool(cfg)
	fake := &fakeDeleteDrive{children: map[string][]map[string]interface{}{},
		gone: map[string]bool{}}
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)

	cache := newCannotSeeCache()
	cache.mark(svc, "sub1")
	if got := cache.filter(svc, []string{"sub1", "sub2"}); len(got) != 1 {
		t.Fatalf("fresh filter=%v, want [sub2]", got)
	}
	if got := cache.filterFinal(svc, []string{"sub1", "sub2"}); len(got) != 1 {
		t.Fatalf("fresh final filter=%v, want [sub2]", got)
	}
	// Age the verdict past the final TTL but inside the
	// general TTL.
	cache.mu.Lock()
	cache.bySvc[svc]["sub1"] = time.Now().Add(-cannotSeeFinalTTL - time.Second)
	cache.mu.Unlock()
	if got := cache.filterFinal(svc, []string{"sub1", "sub2"}); len(got) != 2 {
		t.Fatalf("aged final filter=%v, want both re-probed", got)
	}
	if got := cache.filter(svc, []string{"sub1", "sub2"}); len(got) != 1 {
		t.Fatalf("aged general filter=%v, want [sub2]", got)
	}
}

// Round 38 M4: depth is priced serially in the estimate
// and refused honestly (413, deep message), and
// enumeration of a narrow chain aborts early when the
// measured pace proves the serial delete phase cannot
// fit the remaining budget.
func TestRound38DepthEstimateAndEnumeration(t *testing.T) {
	deep := deletePhaseEstimateForDepth(0, 1000, 1, 1, 1000)
	wide := deletePhaseEstimateForDepth(0, 1000, 1, 1, 1)
	if deep.serialEst < 20*time.Minute {
		t.Fatalf("serialEst=%v, want >20m for depth 1000", deep.serialEst)
	}
	if !deep.tooDeep() || wide.tooDeep() {
		t.Fatalf("tooDeep deep=%v wide=%v", deep.tooDeep(), wide.tooDeep())
	}
	if deep.est <= wide.est+20*time.Minute {
		t.Fatalf("deep est %v not >> wide est %v", deep.est, wide.est)
	}
	if !strings.Contains(tooLargeMessage(deep), "deeply nested") {
		t.Fatalf("deep 413 message %q", tooLargeMessage(deep))
	}
	// Measured-latency scaling only ever shrinks.
	scaled := deletePhaseEstimateForDepth(0, 1000, 12, 2, 1)
	before := scaled.est
	scaled.scaleDown(25 * time.Millisecond)
	if scaled.est >= before {
		t.Fatalf("scaleDown(25ms) est %v >= %v", scaled.est, before)
	}
	scaled.scaleDown(2 * time.Second)
	if scaled.est >= before {
		t.Fatalf("scaleDown(2s) grew est to %v", scaled.est)
	}

	// Chain enumeration abort.
	cfg := testConfig(t)
	chain := map[string][]map[string]interface{}{}
	prev := "fold1"
	for i := 1; i <= 300; i++ {
		id := fmt.Sprintf("c%d", i)
		chain[prev] = []map[string]interface{}{
			child(id, drive.FolderMimeType, "a@example.com")}
		chain[id] = []map[string]interface{}{}
		prev = id
	}
	fake := &fakeDeleteDrive{children: chain, gone: map[string]bool{},
		listDelay: 5 * time.Millisecond}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_, err := enumerateDescendants(ctx, svc, "fold1", nil)
	if !errors.Is(err, errDeleteTooDeep) {
		t.Fatalf("chain enumeration err=%v, want errDeleteTooDeep", err)
	}
	if time.Since(start) >= 2*time.Second {
		t.Fatal("chain enumeration expired instead of aborting early")
	}

	// Handler: deep tree refused 413 before deleting.
	fake2 := &fakeDeleteDrive{children: chain, gone: map[string]bool{}}
	pool2 := drive.NewPool(cfg)
	svc2 := fake2.service(t)
	pool2.SetClient("a@example.com", svc2)
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTreeDeadline(cfg, pool2, rec, req, "fold1",
		round12Found(pool2, svc2), time.Now().Add(10*time.Second))
	if rec.Code != http.StatusRequestEntityTooLarge ||
		!strings.Contains(rec.Body.String(), "deeply nested") {
		t.Fatalf("got %d (%s), want 413 deeply nested",
			rec.Code, rec.Body.String())
	}
	if len(fake2.deleted) != 0 {
		t.Fatalf("deleted %v despite deep refusal", fake2.deleted)
	}
}

// Round 38 lows: 413-vs-502 classification keys on the
// overall ctx, not a per-call deadline error; log refs
// are keyed, 64-bit, and identical across packages;
// error rendering carries status/reason only.
func TestRound38ClassificationAndRedaction(t *testing.T) {
	cache := newCannotSeeCache()
	cache.noteFallback()
	if deleteTooLargeVerdict(context.Background(), cache) {
		t.Fatal("live ctx classified too-large")
	}
	expired, cancel := context.WithDeadline(context.Background(),
		time.Now().Add(-time.Second))
	defer cancel()
	if !deleteTooLargeVerdict(expired, cache) {
		t.Fatal("expired overall ctx + fallback not too-large")
	}
	if deleteTooLargeVerdict(expired, newCannotSeeCache()) {
		t.Fatal("expired ctx without fallback classified too-large")
	}

	for _, raw := range []string{"some-drive-id-123", "user@example.com"} {
		ref := logRef(raw)
		if strings.Contains(ref, raw) || !strings.HasPrefix(ref, "ref:") ||
			len(ref) != len("ref:")+16 {
			t.Fatalf("logRef(%q)=%q, want ref:+16 hex", raw, ref)
		}
		if ref != drive.LogRef(raw) {
			t.Fatal("handlers/drive logRef disagree")
		}
		if logRef(raw) != ref {
			t.Fatal("logRef not stable within run")
		}
	}
	gerr := &googleapi.Error{Code: 403,
		Message: "user@example.com cannot see some-drive-id-123",
		Errors:  []googleapi.ErrorItem{{Reason: "insufficientFilePermissions"}}}
	if got := logErrStatus(gerr); got != "status 403 insufficientFilePermissions" {
		t.Fatalf("logErrStatus=%q, want status/reason only", got)
	}
}

// Round 38 lows: scheduler trigger decays on medium
// cost instead of sticking at the backed-off value.
func TestRound38SchedulerTriggerDecay(t *testing.T) {
	now := time.Now()
	sch := &deleteReverifyScheduler{lastVerify: now}
	sch.record(30*time.Second, now)
	if sch.trigger() != 512 {
		t.Fatalf("trigger=%d, want 512 after expensive reverify", sch.trigger())
	}
	sch.record(4*time.Second, now)
	if sch.trigger() != deleteReverifyItemTrigger {
		t.Fatalf("trigger=%d, want decayed to %d",
			sch.trigger(), deleteReverifyItemTrigger)
	}
}

// Round 38 lows: static 304 carries the serving
// variant's ETag, 416 strips ETag/immutable, and the
// compression waiter is time-bounded under leader churn.
func TestRound38StaticLows(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.js")
	if err := os.WriteFile(path,
		[]byte(strings.Repeat("function panel(){return 42;}\n", 4000)),
		0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Content-hash ETags: derive variant forms from the
	// plain response's ETag.
	plainReq := httptest.NewRequest("GET", "/app.js", nil)
	plainRec := httptest.NewRecorder()
	serveStaticFile(plainRec, plainReq, path, "public, max-age=3600")
	plainETag := plainRec.Header().Get("ETag")
	brETag := strings.TrimSuffix(plainETag, `"`) + `-br"`
	gzipETag := strings.TrimSuffix(plainETag, `"`) + `-gzip"`

	// br known-incompressible, gzip cached: gzip serves.
	brKey := compressedCacheKeyFor(path, info, "br")
	gzipKey := compressedCacheKeyFor(path, info, "gzip")
	gzipCache.evict(brKey)
	gzipCache.evict(gzipKey)
	defer gzipCache.evict(brKey)
	defer gzipCache.evict(gzipKey)
	gzipCache.mu.Lock()
	gzipCache.storeNegativeTTLLocked(brKey, time.Minute)
	gzipCache.storeLocked(gzipKey, []byte("gzip-bytes"))
	gzipCache.mu.Unlock()

	req := httptest.NewRequest("GET", "/app.js", nil)
	req.Header.Set("Accept-Encoding", "br, gzip")
	req.Header.Set("If-None-Match", gzipETag)
	rec := httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public, max-age=3600")
	if rec.Code != http.StatusNotModified {
		t.Fatalf("INM gzip code=%d, want 304", rec.Code)
	}
	if rec.Header().Get("ETag") != gzipETag {
		t.Fatalf("304 ETag=%q, want serving variant %q (not br %q)",
			rec.Header().Get("ETag"), gzipETag, brETag)
	}

	// 416: unsatisfiable Range strips ETag + immutable.
	req = httptest.NewRequest("GET", "/app.js?v=1", nil)
	req.Header.Set("Range", "bytes=999999999-")
	rec = httptest.NewRecorder()
	serveStaticFile(rec, req, path, "private, max-age=31536000, immutable")
	if rec.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("range code=%d, want 416", rec.Code)
	}
	if rec.Header().Get("ETag") != "" ||
		rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("416 headers ETag=%q CC=%q, want stripped/no-store",
			rec.Header().Get("ETag"), rec.Header().Get("Cache-Control"))
	}
	_ = plainETag

	// Waiter bound: leader queued on a full semaphore
	// with a live ctx gives up at compressWaitTimeout.
	oldWait := compressWaitTimeout
	compressWaitTimeout = 50 * time.Millisecond
	defer func() { compressWaitTimeout = oldWait }()
	compressSem <- struct{}{}
	compressSem <- struct{}{}
	defer func() { <-compressSem; <-compressSem }()
	gzipCache.evict(brKey)
	start := time.Now()
	if _, ok := compressedStaticCtx(context.Background(), path, info, "br"); ok {
		t.Fatal("compression succeeded despite full semaphore")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("compression waiter not time-bounded")
	}
}
