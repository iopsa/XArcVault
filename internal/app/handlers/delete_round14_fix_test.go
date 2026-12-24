package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"drivestash/internal/app/drive"

	"google.golang.org/api/googleapi"
)

// H1: a subfolder moved out of the tree after enumeration
// takes its whole subtree out of the delete set — its files
// must not be permanently deleted from their new home.
func TestDeleteFolderTreeMovedOutSubtreeSkipped(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {
			child("sub1", drive.FolderMimeType, "a@example.com"),
			child("fileA", "text/plain", "a@example.com"),
		},
		"sub1": {child("fileC", "text/plain", "a@example.com")},
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{},
		movedOut: map[string][]string{}}
	// Once sub1 has been enumerated, it is moved out.
	fake.listHook = func(parent string) {
		if parent == "sub1" {
			fake.mu.Lock()
			fake.movedOut["sub1"] = []string{"other"}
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
		t.Fatalf("got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	for _, id := range fake.deleted {
		if id == "sub1" || id == "fileC" {
			t.Fatalf("moved-out subtree item %s deleted (deleted=%v)", id, fake.deleted)
		}
	}
	// fileA + fold1 itself still deleted.
	if len(fake.deleted) != 2 {
		t.Fatalf("deleted %v, want fileA+fold1", fake.deleted)
	}
}

// H1: top folder moved out during enumeration aborts before
// anything is deleted.
func TestDeleteFolderTreeTopMovedOutAborts(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {child("fileA", "text/plain", "a@example.com")},
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{},
		movedOut: map[string][]string{"fold1": {"other"}}}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	found := round12Found(pool, svc)
	found.File.Parents = []string{"rootX"}
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", found)
	if rec.Code != http.StatusConflict {
		t.Fatalf("got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	if len(fake.deleted) != 0 {
		t.Fatalf("deleted %v despite top moved out", fake.deleted)
	}
}

// M1: batch claim registers a page under one gate acquisition
// and reports the claimed prefix on conflict.
func TestClaimFolderDeleteBatch(t *testing.T) {
	other := nextDeleteToken()
	if claimFolderDeleteForTest("batchTaken", other, nil) != claimOK {
		t.Fatal("pre-claim failed")
	}
	defer releaseFolderDeleteToken(other, []string{"batchTaken"})
	token := nextDeleteToken()
	claimed, result := claimFolderDeleteBatchForTest(
		[]string{"batchA", "batchB", "batchTaken", "batchC"}, token, nil)
	defer releaseFolderDeleteToken(token, claimed)
	if result != claimConflictDelete {
		t.Fatalf("result=%v, want conflict", result)
	}
	if len(claimed) != 2 || claimed[0] != "batchA" || claimed[1] != "batchB" {
		t.Fatalf("claimed=%v, want [batchA batchB]", claimed)
	}
	if folderDeleteInProgress("batchC") {
		t.Fatal("batchC claimed past the conflict")
	}
}

// M3: circuit breaker stops a batch of systemic failures
// instead of attempting every node.
func TestDeleteCircuitBreaker(t *testing.T) {
	oldBackoff, oldThreshold, oldPar := deleteRetryBackoff, deleteCircuitThreshold, deleteParallelism
	deleteRetryBackoff = 0
	deleteCircuitThreshold = 4
	deleteParallelism = 4
	defer func() {
		deleteRetryBackoff, deleteCircuitThreshold, deleteParallelism = oldBackoff, oldThreshold, oldPar
	}()
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{"fold1": {}}
	fail := map[string]bool{}
	for i := 0; i < 100; i++ {
		id := fmt.Sprintf("file%03d", i)
		tree["fold1"] = append(tree["fold1"], child(id, "text/plain", "a@example.com"))
		fail[id] = true
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{}, failIDs: fail}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svc))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("got %d (%s), want 502 partial", rec.Code, rec.Body.String())
	}
	// Without the breaker: 100 nodes x 3 attempts = 300 DELETEs.
	if attempts := fake.deleteAttempts.Load(); attempts >= 60 {
		t.Fatalf("delete attempts=%d, circuit breaker did not stop the batch", attempts)
	}
}

// M3: Retry-After honored (capped), systemic classification.
func TestRetryAfterAndSystemic(t *testing.T) {
	err := &googleapi.Error{Code: 429, Header: http.Header{"Retry-After": {"7"}}}
	if d := retryAfterDelay(err); d != 7*time.Second {
		t.Fatalf("retryAfter=%v, want 7s", d)
	}
	err.Header.Set("Retry-After", "3600")
	if d := retryAfterDelay(err); d != 30*time.Second {
		t.Fatalf("retryAfter cap=%v, want 30s", d)
	}
	if !isSystemicDriveError(&googleapi.Error{Code: 401}) {
		t.Fatal("401 not systemic")
	}
	if isSystemicDriveError(&googleapi.Error{Code: 403,
		Errors: []googleapi.ErrorItem{{Reason: "insufficientFilePermissions"}}}) == false {
		// auth-ish 403 is systemic per classifier
		t.Fatal("auth 403 not systemic")
	}
	if isSystemicDriveError(&googleapi.Error{Code: 404}) {
		t.Fatal("404 systemic, want per-item")
	}
}

// M4/M5: twin poison is sticky OR across releases and every
// release (clean included) poisons the successor window,
// which covers skew+lookup.
func TestUploadTwinStickyPoison(t *testing.T) {
	if uploadTwinTombstoneTTL < landedUploadClockSkew+landedUploadLookupTimeout {
		t.Fatalf("tombstone TTL %v < skew+lookup %v",
			uploadTwinTombstoneTTL, landedUploadClockSkew+landedUploadLookupTimeout)
	}
	// Ambiguous first, clean last: successor still poisoned.
	a := acquireUploadTwin("foldT", "x.txt")
	b := acquireUploadTwin("foldT", "x.txt")
	a.Release()
	b.ReleaseClean()
	succ := acquireUploadTwin("foldT", "x.txt")
	if !succ.Overlapped() {
		t.Fatal("successor not poisoned after ambiguous+clean releases")
	}
	succ.Release()
	// Single clean leg: successor poisoned too (M5).
	c := acquireUploadTwin("foldT", "y.txt")
	c.ReleaseClean()
	succ2 := acquireUploadTwin("foldT", "y.txt")
	defer succ2.Release()
	if !succ2.Overlapped() {
		t.Fatal("successor after clean leg not poisoned")
	}
}

// Low: duplicate (multi-parent) entries do not bill against
// the unique descendant cap.
func TestEnumerateDuplicatesNotBilledToUniqueCap(t *testing.T) {
	oldMax := maxDeleteDescendants
	maxDeleteDescendants = 10
	defer func() { maxDeleteDescendants = oldMax }()
	tree := map[string][]map[string]interface{}{"fold1": {}, "sub1": {}}
	for i := 0; i < 30; i++ {
		tree["fold1"] = append(tree["fold1"],
			child("sub1", drive.FolderMimeType, "a@example.com"),
			child("fileA", "text/plain", "a@example.com"))
	}
	tree["sub1"] = append(tree["sub1"], child("fileC", "text/plain", "a@example.com"))
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{}}
	svc := fake.service(t)
	nodes, err := enumerateDescendants(context.Background(), svc, "fold1",
		func([]string) error { return nil })
	if err != nil {
		t.Fatalf("enumerate err=%v, duplicates billed to unique cap", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("nodes=%d, want 3 unique", len(nodes))
	}
}

// M7: wait returns false while the claim stays held.
func TestWaitDeleteClaimReleaseHeld(t *testing.T) {
	oldWait := uploadPostLegClaimWait
	uploadPostLegClaimWait = 300 * time.Millisecond
	defer func() { uploadPostLegClaimWait = oldWait }()
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{"fold1": {}}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{}}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	token := nextDeleteToken()
	if _, result := claimFolderDeleteTopForTest("fold1", token); result != claimOK {
		t.Fatal("claim failed")
	}
	defer releaseFolderDeleteToken(token, []string{"fold1"})
	stamp := pool.CaptureHealthStamp("a@example.com")
	if waitDeleteClaimRelease(context.Background(), cfg, pool, svc, stamp, "fold1") {
		t.Fatal("wait reported release while claim held")
	}
}
