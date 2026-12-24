package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
)

// Round 37 H1: the 5000-folder / 12-account / spread-owner
// scenario must budget the per-folder fallback explicitly
// so the phase deadline covers the pre-checks instead of
// expiring in them on every identical retry.
func TestRound37DeleteEstimateFallbackScenario(t *testing.T) {
	est := deletePhaseEstimateFor(0, 5000, 12, 12)
	// First verify at fallback worst case: union 12 x
	// (5000 folders + 5 pages). First cross-check is
	// cache-aware (round 38 false-413 model): verify ran
	// first and marked every union account's cannot-see
	// folders, so with union == accounts the cross-check
	// lists in batch chunks: 12 x (200 chunks + 5 pages).
	if est.crossFirst != 12*205 || est.verifyFirst != 12*5005 {
		t.Fatalf("fallback budget cross=%d verify=%d, want %d/%d",
			est.crossFirst, est.verifyFirst, 12*205, 12*5005)
	}
	// Folder base is x5 (sub-batch parentage + parentage +
	// empty owner + empty top + delete), not x3.
	if est.baseCalls != 25000 {
		t.Fatalf("baseCalls=%d, want 25000", est.baseCalls)
	}
	// Raw projection ~21.2min at 250ms/32 workers: inside
	// the 28min overall cap, and the deadline (25min cap)
	// covers it -- the round-36 deadline for this tree
	// was ~10.1min, expiring during the pre-checks.
	if est.est >= deleteOverallTimeout {
		t.Fatalf("est %v exceeds overall %v", est.est, deleteOverallTimeout)
	}
	if est.deadline < est.est {
		t.Fatalf("deadline %v < est %v: pre-checks expire, retry stalls identically",
			est.deadline, est.est)
	}
	if est.deadline <= 20*time.Minute {
		t.Fatalf("deadline %v, want well past the old ~10.1min", est.deadline)
	}
	// Remaining work after pre-checks fits, including
	// the round-38 final-cross-check re-probe of aged
	// cannot-see verdicts (M3), priced at job
	// granularity since round 39 (M1: barrier waves of
	// chunk x account jobs, ~16min here, not the old
	// calls/workers ~13min).
	if est.remainingWork() > 17*time.Minute {
		t.Fatalf("remainingWork %v unexpectedly large", est.remainingWork())
	}
	t.Logf("5000 folders/12 accounts/union12: calls=%d est=%v deadline=%v remaining=%v",
		est.calls, est.est, est.deadline, est.remainingWork())
	// Union size is real, not assumed ~2.
	small := deletePhaseEstimateFor(0, 5000, 12, 2)
	if small.verifyFirst != 2*5005 || small.est >= est.est {
		t.Fatalf("union2 verify=%d est=%v, want smaller than union12", small.verifyFirst, small.est)
	}
	// Pagination: 5000 children add pages to each pass.
	if got := deletePhaseEstimateFor(5000, 0, 1, 1); got.crossFirst != 5 {
		t.Fatalf("pagination crossFirst=%d, want 5 pages", got.crossFirst)
	}
}

// Round 37 H1: the cannot-see cache makes the fallback a
// once-per-(account,folder) cost: the second cross-check
// through the same cache lists in batch, not per-folder.
func TestRound37CannotSeeCacheCrossCheckOnce(t *testing.T) {
	cfg := testConfig(t)
	gone := map[string]bool{}
	folderIDs := make([]string, 0, crossCheckChunkFolders)
	allowed := map[string]bool{}
	for i := 0; i < crossCheckChunkFolders; i++ {
		id := fmt.Sprintf("p%d", i)
		folderIDs = append(folderIDs, id)
		allowed[id] = true
	}
	fakeA := &fakeDeleteDrive{children: map[string][]map[string]interface{}{}, gone: gone}
	fakeB := &fakeDeleteDrive{
		children: map[string][]map[string]interface{}{
			"p24": {child("hidden", "text/plain", "b@example.com")},
		},
		gone:             gone,
		cannotSeeParents: map[string]bool{"p0": true},
	}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", fakeA.service(t))
	pool.SetClient("b@example.com", fakeB.service(t))

	cache := newCannotSeeCache()
	outside, err := crossCheckFoldersAllAccountsCache(
		context.Background(), pool, folderIDs, allowed, cache)
	if err != nil || outside != "hidden" {
		t.Fatalf("first cross-check outside=%q err=%v", outside, err)
	}
	if !cache.fallbackTriggered() {
		t.Fatal("fallback not recorded")
	}
	first := fakeB.listCalls.Load()
	// Batch refused (1) + per-folder fallback (25).
	if first != 26 {
		t.Fatalf("first cross-check B list calls=%d, want 26", first)
	}
	outside, err = crossCheckFoldersAllAccountsCache(
		context.Background(), pool, folderIDs, allowed, cache)
	if err != nil || outside != "hidden" {
		t.Fatalf("second cross-check outside=%q err=%v", outside, err)
	}
	if delta := fakeB.listCalls.Load() - first; delta != 1 {
		t.Fatalf("second cross-check B list calls +%d, want 1 batch (cache-filtered)", delta)
	}
}

// Round 37 M1: claim gate acquisition is ctx-aware and a
// dead ctx registers no claim; parentChain caps total
// expanded nodes.
func TestRound37ClaimGateCtxAndParentChainCap(t *testing.T) {
	mutationGate.RLock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	_, _, err := claimFolderDeleteTopCtx(ctx, "gateCtxFold", nextDeleteToken())
	cancel()
	mutationGate.RUnlock()
	if err == nil {
		t.Fatal("claim behind held gate with expiring ctx succeeded")
	}
	if folderDeleteInProgress("gateCtxFold") {
		t.Fatal("claim registered despite ctx expiry")
	}

	cfg := testConfig(t)
	children := map[string][]map[string]interface{}{}
	var parents []string
	for i := 0; i < 300; i++ {
		id := fmt.Sprintf("n%d", i)
		parents = append(parents, id)
		children["p"] = append(children["p"], child(id, drive.FolderMimeType, "a@example.com"))
	}
	fake := &fakeDeleteDrive{children: children, gone: map[string]bool{}}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	if _, err := parentChainReachesRoot(context.Background(), cfg, svc, parents); err == nil {
		t.Fatal("wide parent chain not capped")
	}
	if got := fake.getCalls.Load(); got > 256 {
		t.Fatalf("parent chain GETs=%d, want <=256 node cap", got)
	}
}

// Round 37 M2: a subfolder that moves out during the file
// phase, with a new child added in its new home, must not
// false-block the folder phase.
func TestRound37MovedOutFolderNoFalseBlock(t *testing.T) {
	cfg := testConfig(t)
	gone := map[string]bool{}
	tree := map[string][]map[string]interface{}{
		"fold1": {
			child("sub1", drive.FolderMimeType, "a@example.com"),
			child("fileA", "text/plain", "a@example.com"),
		},
		"sub1": {},
	}
	fakeA := &fakeDeleteDrive{children: tree, gone: gone,
		movedOut: map[string][]string{}}
	fakeA.deleteHook = func(id string) {
		if id != "fileA" {
			return
		}
		fakeA.mu.Lock()
		fakeA.movedOut["sub1"] = []string{"outside"}
		fakeA.children["sub1"] = append(fakeA.children["sub1"],
			child("newchild", "text/plain", "a@example.com"))
		fakeA.mu.Unlock()
	}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)

	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svcA))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d (%s), want 200 (moved-out subfolder preserved, top deleted)",
			rec.Code, rec.Body.String())
	}
	for _, id := range fakeA.deleted {
		if id == "sub1" || id == "newchild" {
			t.Fatalf("%s deleted from its new home (deleted %v)", id, fakeA.deleted)
		}
	}
	if !strings.Contains(rec.Body.String(), `"skipped":1`) {
		t.Fatalf("body %s, want skipped:1 for the moved-out subfolder", rec.Body.String())
	}
}

// Round 37 M3: folder-only tree, hidden child added into
// a subfolder during the folder phase (visible only to a
// third account) is caught by the per-sub-batch
// cross-check before that subfolder deletes.
func TestRound37FolderOnlyConcurrentAddSubBatch(t *testing.T) {
	old := deleteSubBatchSize
	deleteSubBatchSize = 1
	defer func() { deleteSubBatchSize = old }()

	cfg := testConfig(t)
	gone := map[string]bool{}
	treeA := map[string][]map[string]interface{}{
		"fold1": {
			child("subA", drive.FolderMimeType, "a@example.com"),
			child("subB", drive.FolderMimeType, "a@example.com"),
		},
		"subA": {}, "subB": {},
	}
	treeC := map[string][]map[string]interface{}{"subA": {}, "subB": {}}
	fakeA := &fakeDeleteDrive{children: treeA, gone: gone}
	fakeC := &fakeDeleteDrive{children: treeC, gone: gone}
	fakeA.deleteHook = func(id string) {
		other := ""
		if id == "subA" {
			other = "subB"
		} else if id == "subB" {
			other = "subA"
		} else {
			return
		}
		fakeC.mu.Lock()
		fakeC.children[other] = append(fakeC.children[other],
			child("hidden", "text/plain", "c@example.com"))
		fakeC.mu.Unlock()
	}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	pool.SetClient("c@example.com", fakeC.service(t))

	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svcA))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("got %d (%s), want 502 partial", rec.Code, rec.Body.String())
	}
	subDeleted := 0
	for _, id := range fakeA.deleted {
		if id == "fold1" {
			t.Fatalf("top deleted around hidden child (deleted %v)", fakeA.deleted)
		}
		if id == "subA" || id == "subB" {
			subDeleted++
		}
	}
	if subDeleted != 1 {
		t.Fatalf("subfolders deleted=%d (%v), want exactly 1 (second kept by sub-batch cross-check)",
			subDeleted, fakeA.deleted)
	}
}

// Round 37 lows: scheduler item trigger fires at 256 items
// despite a large seeded cost; trigger backs off when a
// reverify proves expensive.
func TestRound37SchedulerItemTrigger(t *testing.T) {
	now := time.Now()
	sch := &deleteReverifyScheduler{lastVerify: now, lastCost: time.Minute,
		itemsSince: deleteReverifyItemTrigger}
	if sch.due(now.Add(time.Second)) {
		t.Fatal("item trigger fired inside the 2s floor gate")
	}
	if !sch.due(now.Add(2 * time.Second)) {
		t.Fatal("item trigger did not fire at 256 items + 2s despite large seeded cost")
	}
	sch.record(30*time.Second, now)
	if sch.trigger() != 512 {
		t.Fatalf("trigger after expensive reverify=%d, want 512 backoff", sch.trigger())
	}
	sch.record(100*time.Millisecond, now)
	if sch.trigger() != deleteReverifyItemTrigger {
		t.Fatalf("trigger after cheap reverify=%d, want reset to 256", sch.trigger())
	}
}

// Round 37 lows: static q=NaN refused, 412 strips
// representation headers, early INM does not claim an
// undecided variant.
func TestRound37StaticLows(t *testing.T) {
	if q := acceptEncodingQ(";q=NaN"); q != 0 {
		t.Fatalf("identity;q=NaN q=%v, want 0 refused", q)
	}
	req := httptest.NewRequest("GET", "/app.js", nil)
	req.Header.Set("Accept-Encoding", "identity;q=NaN")
	if _, _, refused := parseAcceptEncoding(req); !refused {
		t.Fatal("identity;q=NaN not refused")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "app.js")
	if err := os.WriteFile(path,
		[]byte(strings.Repeat("function panel(){return 42;}\n", 4000)), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// 412: If-Match mismatch carries no ETag/immutable.
	req = httptest.NewRequest("GET", "/app.js?v=1", nil)
	req.Header.Set("If-Match", `"nope"`)
	rec := httptest.NewRecorder()
	serveStaticFile(rec, req, path, "private, max-age=31536000, immutable")
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("If-Match mismatch code=%d, want 412", rec.Code)
	}
	if rec.Header().Get("ETag") != "" ||
		rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("412 headers ETag=%q CC=%q, want stripped/no-store",
			rec.Header().Get("ETag"), rec.Header().Get("Cache-Control"))
	}
	// INM with the br ETag on a cold cache: no early 304
	// claim for an undecided variant, and cold brotli no
	// longer blocks the request when gzip is accepted --
	// gzip serves (200, its own ETag; the br validator
	// does not match it) while brotli compresses in the
	// background. Once warm, the same INM 304s with the
	// br ETag. ETags are content-hash based, so derive
	// the br form from a plain response's ETag.
	req = httptest.NewRequest("GET", "/app.js", nil)
	rec = httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public, max-age=3600")
	plainETag := rec.Header().Get("ETag")
	brETag := strings.TrimSuffix(plainETag, `"`) + `-br"`
	gzipETag := strings.TrimSuffix(plainETag, `"`) + `-gzip"`
	key := compressedCacheKeyFor(path, info, "br")
	gzipKey := compressedCacheKeyFor(path, info, "gzip")
	gzipCache.evict(key)
	gzipCache.evict(gzipKey)
	defer gzipCache.evict(key)
	defer gzipCache.evict(gzipKey)
	req = httptest.NewRequest("GET", "/app.js", nil)
	req.Header.Set("Accept-Encoding", "br, gzip")
	req.Header.Set("If-None-Match", brETag)
	rec = httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public, max-age=3600")
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != gzipETag ||
		rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("cold INM br code=%d etag=%q enc=%q, want 200 gzip %q",
			rec.Code, rec.Header().Get("ETag"),
			rec.Header().Get("Content-Encoding"), gzipETag)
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
	req = httptest.NewRequest("GET", "/app.js", nil)
	req.Header.Set("Accept-Encoding", "br, gzip")
	req.Header.Set("If-None-Match", brETag)
	rec = httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public, max-age=3600")
	if rec.Code != http.StatusNotModified || rec.Header().Get("ETag") != brETag {
		t.Fatalf("warm INM br code=%d etag=%q, want 304 with br ETag",
			rec.Code, rec.Header().Get("ETag"))
	}
}

// Round 37 low: peek cancel cannot fire after success.
func TestRound37PeekNoCancelAfterSuccess(t *testing.T) {
	for i := 0; i < 50; i++ {
		cancelled := false
		body := strings.NewReader("hello")
		n, err := peekDownloadBody(body, make([]byte, 64), 5,
			time.Millisecond, func() { cancelled = true })
		if n != 5 {
			t.Fatalf("peek n=%d err=%v, want 5 bytes", n, err)
		}
		time.Sleep(3 * time.Millisecond)
		if cancelled {
			t.Fatal("peek timer cancelled after successful peek")
		}
	}
}

// Round 37 low: markStaged drops the phantom unwritten
// promise so other uploads are not 507ed during the leg.
func TestRound37DiskPromiseMarkStaged(t *testing.T) {
	dir := t.TempDir()
	a := newDiskStagingReservation(dir)
	defer a.release()
	b := newDiskStagingReservation(dir)
	defer b.release()
	diskStagingMu.Lock()
	a.promised = 1000
	a.checkedTo = 1000
	a.staged = 400
	unwritten := b.othersUnwrittenLocked()
	diskStagingMu.Unlock()
	if unwritten != 600 {
		t.Fatalf("unwritten=%d, want 600 phantom span", unwritten)
	}
	a.markStaged(400)
	diskStagingMu.Lock()
	unwritten = b.othersUnwrittenLocked()
	diskStagingMu.Unlock()
	if unwritten != 0 {
		t.Fatalf("unwritten after markStaged=%d, want 0", unwritten)
	}
}

// Round 37 low: log refs never carry the raw value.
func TestRound37LogRefRedaction(t *testing.T) {
	for _, raw := range []string{"some-drive-id-123", "user@example.com", "secret name.pdf"} {
		ref := logRef(raw)
		if strings.Contains(ref, raw) || !strings.HasPrefix(ref, "ref:") {
			t.Fatalf("logRef(%q)=%q leaks raw value", raw, ref)
		}
		if logRef(raw) != ref {
			t.Fatal("logRef not stable")
		}
	}
}

// Round 37 low: cross-check health-marks EVERY failing
// account, not only the first error's stamp.
func TestRound37CrossCheckHealthMarksAll(t *testing.T) {
	cfg := testConfig(t)
	gone := map[string]bool{}
	pool := drive.NewPool(cfg)
	fakeA := &fakeDeleteDrive{children: map[string][]map[string]interface{}{}, gone: gone}
	pool.SetClient("a@example.com", fakeA.service(t))
	for _, email := range []string{"b@example.com", "c@example.com"} {
		fake := &fakeDeleteDrive{children: map[string][]map[string]interface{}{},
			gone: gone, listStatus: http.StatusUnauthorized, listReason: "authError"}
		pool.SetClient(email, fake.service(t))
	}
	_, err := crossCheckFoldersAllAccounts(context.Background(), pool,
		[]string{"p0"}, map[string]bool{"p0": true})
	if err == nil {
		t.Fatal("cross-check with auth-dead accounts succeeded")
	}
	for _, email := range []string{"b@example.com", "c@example.com"} {
		if status, _ := pool.AccountHealth(email); status == drive.HealthOK {
			t.Fatalf("account %s not health-marked after cross-check auth failure", email)
		}
	}
}

// Round 37 low: multi-parent cycle reachability is
// deterministic (reverse BFS, no memo poisoning).
func TestRound37VerifyChainsCycle(t *testing.T) {
	cfg := testConfig(t)
	gone := map[string]bool{}
	tree := map[string][]map[string]interface{}{
		"fold1": {child("subA", drive.FolderMimeType, "a@example.com")},
		"subA":  {child("subB", drive.FolderMimeType, "a@example.com")},
		"subB":  {child("subA", drive.FolderMimeType, "a@example.com")},
	}
	fakeA := &fakeDeleteDrive{children: tree, gone: gone}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	stamp := pool.CaptureHealthStamp("a@example.com")
	folders := []deleteNode{
		{id: "subA", parent: "fold1", owner: "a@example.com", isFolder: true},
		{id: "subB", parent: "subA", owner: "a@example.com", isFolder: true},
	}
	for i := 0; i < 10; i++ {
		inTree, err := verifyFolderChains(context.Background(), pool, "fold1",
			folders, []enumService{{svc: svcA, stamp: stamp}},
			func(deleteNode) (*gdrive.Service, drive.HealthStamp) { return svcA, stamp })
		if err != nil {
			t.Fatalf("verify err %v", err)
		}
		if !inTree["subA"] || !inTree["subB"] {
			t.Fatalf("cycle folders judged out of tree: %v", inTree)
		}
	}
}
