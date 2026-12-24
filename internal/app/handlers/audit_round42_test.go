package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/drive"
)

// Test-only wrappers over the ctx claim functions
// (round 42 low: the non-ctx production wrappers were
// dead code and were removed; tests keep the short
// shapes through these).
func claimFolderDeleteForTest(id string, token uint64, uploadSnapshot map[string]struct{}) deleteClaimResult {
	_, result, err := claimFolderDeleteBatchCtx(
		context.Background(), []string{id}, token, uploadSnapshot)
	if err != nil {
		panic(err)
	}
	return result
}

func claimFolderDeleteBatchForTest(ids []string, token uint64, uploadSnapshot map[string]struct{}) ([]string, deleteClaimResult) {
	claimed, result, err := claimFolderDeleteBatchCtx(
		context.Background(), ids, token, uploadSnapshot)
	if err != nil {
		panic(err)
	}
	return claimed, result
}

func claimFolderDeleteTopForTest(id string, token uint64) (map[string]struct{}, deleteClaimResult) {
	snapshot, result, err := claimFolderDeleteTopCtx(
		context.Background(), id, token)
	if err != nil {
		panic(err)
	}
	return snapshot, result
}

// resetUploadTwinOverflowForTest clears the detached-leg
// poison state (round 42 low) so a test that shrank the
// registry cap does not poison later tests' legs.
func resetUploadTwinOverflowForTest() {
	uploadTwinRegistry.Lock()
	uploadTwinRegistry.detachedActive = 0
	uploadTwinRegistry.poisonUntil = time.Time{}
	uploadTwinRegistry.lastPrune = time.Time{}
	uploadTwinRegistry.Unlock()
}

// Round 42 M1: a 10,000-folder / 12-account / union-2
// tree priced at density 1 for the 10 cross-unprobed
// accounts (plus the unprobed union fraction) exceeds
// the overall budget -- the permanent false-413 when
// every account can actually see the tree. After a
// clean sample probe the same tree prices at the
// sampled equivalent and fits; a sample at density ~1
// still refuses.
func TestRound42UnprobedSamplePricing(t *testing.T) {
	const folders, accounts, union = 10000, 12, 2
	density := 0.0001 // enumeration probed top+owner, all seeable
	unsampled := deletePhaseEstimateForDensityCrossVerify(
		0, folders, accounts, union, 1, density, 10, 0, 1, time.Minute)
	if unsampled.est <= deleteOverallTimeout {
		t.Fatalf("unsampled est=%v, want > overall budget %v (false-413 shape)",
			unsampled.est, deleteOverallTimeout)
	}
	// Clean 512-folder sample per account, smoothed
	// like the cache density.
	clean := float64(0+1) / float64(deleteUnprobedSampleFolders+2)
	crossEq := 10 * unprobedEquivalent(clean, folders, crossCheckChunkFolders)
	verifyEq := unprobedEquivalent(clean, folders, enumChunkFolders)
	sampled := deletePhaseEstimateSampled(
		0, folders, accounts, union, 1, density, crossEq, 0, verifyEq,
		11*clean, time.Minute)
	t.Logf("unsampled est=%v crossFirst=%d reprobe=%d; sampled est=%v crossFirst=%d reprobe=%d (budget %v)",
		unsampled.est, unsampled.crossFirst, unsampled.reprobeCalls,
		sampled.est, sampled.crossFirst, sampled.reprobeCalls, deleteOverallTimeout)
	if sampled.est > deleteOverallTimeout {
		t.Fatalf("sampled est=%v (crossEq=%.3f verifyEq=%.3f), want within %v",
			sampled.est, crossEq, verifyEq, deleteOverallTimeout)
	}
	if sampled.crossFirst >= unsampled.crossFirst/4 {
		t.Fatalf("sampled crossFirst=%d, want << unsampled %d",
			sampled.crossFirst, unsampled.crossFirst)
	}
	if sampled.reprobeCalls >= unsampled.reprobeCalls/4 {
		t.Fatalf("sampled reprobeCalls=%d, want << unsampled %d (no density-1 reprobe)",
			sampled.reprobeCalls, unsampled.reprobeCalls)
	}
	// Invisible sample: density ~1 prices like unsampled.
	blind := float64(deleteUnprobedSampleFolders+1) /
		float64(deleteUnprobedSampleFolders+2)
	blindEq := 10 * unprobedEquivalent(blind, folders, crossCheckChunkFolders)
	blindEst := deletePhaseEstimateForDensityCrossVerify(
		0, folders, accounts, union, 1, density, blindEq, 0, 1, time.Minute)
	if blindEst.est <= deleteOverallTimeout {
		t.Fatalf("blind-sample est=%v, want > budget (still refuses)", blindEst.est)
	}
	// Equivalent endpoints and monotonicity.
	if got := unprobedEquivalent(0, folders, crossCheckChunkFolders); got != 0 {
		t.Fatalf("equivalent(0)=%v, want 0", got)
	}
	if got := unprobedEquivalent(1, folders, crossCheckChunkFolders); got != 1 {
		t.Fatalf("equivalent(1)=%v, want 1", got)
	}
	// Non-decreasing, saturating at 1 once every chunk
	// would fall back (density >= chunk/folders).
	prev := -1.0
	for _, d := range []float64{0.001, 0.01, 0.1, 0.5, 0.9} {
		eq := unprobedEquivalent(d, folders, crossCheckChunkFolders)
		if eq < prev || eq > 1 || eq <= 0 {
			t.Fatalf("equivalent(%v)=%v, want non-decreasing within (0,1]", d, eq)
		}
		prev = eq
	}
	// Gate wiring: the sample probe runs before the
	// first gate refuses, and the kept gate reuses it.
	src, err := os.ReadFile("files_ops.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"probeUnprobedSample(ctx, cache, svcs, folderIDs)",
		"sampleCrossDensities(folderIDs)",
		"crossEquivalent(folderCount)",
		"crossEquivalent(keptFolders)",
	} {
		if !strings.Contains(string(src), want) {
			t.Fatalf("files_ops.go missing %q", want)
		}
	}
}

// Round 42 M1: the sample probe measures seeable vs
// cannot-see accounts (batch, then per-folder fallback
// for a refused chunk), lands verdicts in the cache,
// and surfaces a non-cannot-see error with its stamp.
func TestRound42ProbeUnprobedSample(t *testing.T) {
	cfg := testConfig(t)
	oldSample := deleteUnprobedSampleFolders
	deleteUnprobedSampleFolders = 50
	defer func() { deleteUnprobedSampleFolders = oldSample }()

	var folderIDs []string
	cannotSee := map[string]bool{}
	for i := 0; i < 100; i++ {
		id := fmt.Sprintf("sf%d", i)
		folderIDs = append(folderIDs, id)
		cannotSee[id] = true
	}
	gone := map[string]bool{}
	fakeSee := &fakeDeleteDrive{children: map[string][]map[string]interface{}{}, gone: gone}
	fakeBlind := &fakeDeleteDrive{children: map[string][]map[string]interface{}{},
		gone: gone, cannotSeeParents: cannotSee}
	pool := drive.NewPool(cfg)
	svcSee := fakeSee.service(t)
	svcBlind := fakeBlind.service(t)
	pool.SetClient("see@example.com", svcSee)
	pool.SetClient("blind@example.com", svcBlind)
	svcs := []enumService{
		{svc: svcSee, stamp: pool.CaptureHealthStamp("see@example.com")},
		{svc: svcBlind, stamp: pool.CaptureHealthStamp("blind@example.com")},
	}
	cache := newCannotSeeCache()
	densities, err := probeUnprobedSample(context.Background(), cache, svcs, folderIDs)
	if err != nil {
		t.Fatal(err)
	}
	if densities[0] > 0.05 {
		t.Fatalf("seeable density=%v, want ~0", densities[0])
	}
	if densities[1] < 0.9 {
		t.Fatalf("blind density=%v, want ~1", densities[1])
	}
	if got := cache.probedCount(svcBlind); got != 50 {
		t.Fatalf("blind probedCount=%d, want 50 sampled", got)
	}
	// Blind account paid batch refusals + per-folder
	// fallback, bounded by the sample, not the tree.
	if calls := fakeBlind.listCalls.Load(); calls > 60 {
		t.Fatalf("blind sample listCalls=%d, want <= 60", calls)
	}

	// Auth failure aborts with the account's stamp.
	fakeDead := &fakeDeleteDrive{children: map[string][]map[string]interface{}{},
		gone: gone, listStatus: http.StatusUnauthorized, listReason: "authError"}
	svcDead := fakeDead.service(t)
	pool.SetClient("dead@example.com", svcDead)
	_, err = probeUnprobedSample(context.Background(), newCannotSeeCache(),
		[]enumService{{svc: svcDead, stamp: pool.CaptureHealthStamp("dead@example.com")}},
		folderIDs)
	var ee *enumError
	if !errors.As(err, &ee) || ee.stamp.Email != "dead@example.com" {
		t.Fatalf("probe auth err=%v, want enumError stamped dead@example.com", err)
	}
}

// Round 42 M2: a multi-parent file whose first-seen
// parent folder moves out before pre-verify is kept
// through its other in-tree parent and deleted; the
// old single-parent attribution dropped it and the
// cross-check aborted 502 on every retry.
func TestRound42MultiParentKeptThroughInTreeParent(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {
			child("subA", drive.FolderMimeType, "a@example.com"),
			child("subB", drive.FolderMimeType, "a@example.com"),
		},
		"subA": {child("fileX", "text/plain", "a@example.com")},
		"subB": {child("fileX", "text/plain", "a@example.com")},
	}
	gone := map[string]bool{}
	fake := &fakeDeleteDrive{children: tree, gone: gone,
		movedOut: map[string][]string{}}
	// subA moves out right after enumeration lists its
	// level (fileX already attributed parents
	// [subA subB]), before pre-verify.
	fake.listHook = func(parent string) {
		if parent == "subB" {
			fake.mu.Lock()
			fake.movedOut["subA"] = []string{"outside"}
			fake.mu.Unlock()
		}
	}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)

	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svc))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d (%s), want 200 (multi-parent file kept via subB)",
			rec.Code, rec.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["skipped"] != float64(1) {
		t.Fatalf("skipped=%v, want 1 (subA preserved) (%s)", resp["skipped"], rec.Body.String())
	}
	deleted := map[string]bool{}
	fake.mu.Lock()
	for _, id := range fake.deleted {
		deleted[id] = true
	}
	fake.mu.Unlock()
	for _, id := range []string{"fileX", "subB", "fold1"} {
		if !deleted[id] {
			t.Fatalf("%s not deleted (deleted=%v)", id, deleted)
		}
	}
	if deleted["subA"] {
		t.Fatal("moved-out subA deleted")
	}
}

// Round 42 low (upload): declared staging promise
// excludes multipart overhead, so an exact-fit file
// is not false-507'd; the per-file limit is checked
// before the disk reservation (413, not 507).
func TestRound42UploadDeclaredStagingExactFit(t *testing.T) {
	orig := diskSpaceFn
	defer func() { diskSpaceFn = orig }()
	// 10 MiB free of 20 MiB total; headroom 1 MiB.
	diskSpaceFn = func(string) (int64, int64, error) { return 10 << 20, 20 << 20, nil }
	dir := t.TempDir()
	// File exactly fills avail-headroom; declared adds
	// multipart overhead on top.
	fileBytes := int64(9 << 20)
	declared := fileBytes + 1000
	d := newDiskStagingReservation(dir)
	defer d.release()
	if err := d.reserveInitial(declaredStagingNeed(declared)); err != nil {
		t.Fatalf("exact-fit reserveInitial: %v", err)
	}
	if err := d.grow(fileBytes); err != nil {
		t.Fatalf("exact-fit grow: %v", err)
	}
	if got := declaredStagingNeed(100); got != 0 {
		t.Fatalf("declaredStagingNeed(100)=%d, want 0 clamp", got)
	}
	// Order pin: per-file limit before reserveInitial.
	src, err := os.ReadFile("upload.go")
	if err != nil {
		t.Fatal(err)
	}
	limitAt := strings.Index(string(src), "perFileLimit > 0 && declaredBytes >")
	reserveAt := strings.Index(string(src), "diskRes.reserveInitial(declaredStagingNeed(declaredBytes))")
	if limitAt < 0 || reserveAt < 0 || limitAt > reserveAt {
		t.Fatalf("per-file limit check (%d) must precede disk reservation (%d)",
			limitAt, reserveAt)
	}
}

// Round 42 low (upload twin): prune scan is throttled
// while full, and the registry stays at the hard cap.
func TestRound42UploadTwinPruneAmortized(t *testing.T) {
	uploadTwinRegistry.Lock()
	saved := uploadTwinRegistry.byKey
	uploadTwinRegistry.byKey = map[uploadTwinKey]*uploadTwinEntry{}
	uploadTwinRegistry.Unlock()
	oldMax, oldInterval := uploadTwinRegistryMax, uploadTwinPruneInterval
	uploadTwinRegistryMax = 2
	uploadTwinPruneInterval = time.Hour
	defer func() {
		uploadTwinRegistryMax, uploadTwinPruneInterval = oldMax, oldInterval
		uploadTwinRegistry.Lock()
		uploadTwinRegistry.byKey = saved
		uploadTwinRegistry.Unlock()
		resetUploadTwinOverflowForTest()
	}()
	h1 := acquireUploadTwin("foldT42", "a.txt")
	h1.Release()
	h2 := acquireUploadTwin("foldT42", "b.txt")
	h2.Release()
	// Expire both tombstones, but the prune throttle
	// (lastPrune=now, interval 1h) must keep the scan
	// from running for the next new key: it goes
	// detached instead of paying O(n).
	uploadTwinRegistry.Lock()
	for _, entry := range uploadTwinRegistry.byKey {
		entry.releasedAt = time.Now().Add(-2 * uploadTwinTombstoneTTL)
	}
	uploadTwinRegistry.lastPrune = time.Now()
	uploadTwinRegistry.Unlock()
	h3 := acquireUploadTwin("foldT42", "c.txt")
	if !h3.Overlapped() {
		t.Fatal("new key at full registry not detached/overlapped")
	}
	uploadTwinRegistry.Lock()
	n := len(uploadTwinRegistry.byKey)
	uploadTwinRegistry.Unlock()
	if n != 2 {
		t.Fatalf("registry len=%d, want hard cap 2 (prune throttled)", n)
	}
	// Once the throttle window passes, prune frees the
	// expired tombstones and the key is retained.
	uploadTwinRegistry.Lock()
	uploadTwinRegistry.lastPrune = time.Now().Add(-2 * time.Hour)
	uploadTwinRegistry.Unlock()
	h4 := acquireUploadTwin("foldT42", "d.txt")
	uploadTwinRegistry.Lock()
	_, retained := uploadTwinRegistry.byKey[uploadTwinKey{"foldT42", "d.txt"}]
	n = len(uploadTwinRegistry.byKey)
	uploadTwinRegistry.Unlock()
	if !retained || n > 2 {
		t.Fatalf("after prune window retained=%v len=%d, want retained within cap", retained, n)
	}
	h4.Release()
	h3.Release()
}

// Round 42 low: password length message says bytes
// (the 72 cap is bcrypt bytes, not characters).
func TestRound42PasswordBytesMessage(t *testing.T) {
	src, err := os.ReadFile("settings.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "at most 72 bytes") ||
		strings.Contains(string(src), "at most 72 characters") {
		t.Fatal("settings password message must say 72 bytes")
	}
}
