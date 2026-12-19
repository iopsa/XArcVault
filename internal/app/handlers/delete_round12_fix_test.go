package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"xarcvault/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
)

func round12Found(pool *drive.Pool, svc *gdrive.Service) *drive.Found {
	return &drive.Found{Service: svc, Email: "a@example.com",
		File:  &gdrive.File{Id: "fold1", MimeType: drive.FolderMimeType, Owners: []*gdrive.User{{EmailAddress: "a@example.com"}}},
		Stamp: pool.CaptureHealthStamp("a@example.com")}
}

// H1: registry check walks the ancestor chain — a file deep
// inside a claimed tree is blocked even though its own id (and
// its parent folder id) were never registered.
func TestFolderDeleteBlocksAncestorChain(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {child("sub1", drive.FolderMimeType, "a@example.com")},
		"sub1":  {child("fileC", "text/plain", "a@example.com")},
		"other": {child("fileD", "text/plain", "a@example.com")},
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{}}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	stamp := pool.CaptureHealthStamp("a@example.com")

	if blocked, err := folderDeleteBlocks(context.Background(), pool, svc, stamp, "fileC"); err != nil || blocked {
		t.Fatalf("no delete running: blocked=%v err=%v, want false/nil", blocked, err)
	}
	token := nextDeleteToken()
	if !claimFolderDelete("fold1", token) {
		t.Fatal("claim fold1 failed")
	}
	defer releaseFolderDeleteToken(token, []string{"fold1"})
	if blocked, err := folderDeleteBlocks(context.Background(), pool, svc, stamp, "fileC"); err != nil || !blocked {
		t.Fatalf("descendant file: blocked=%v err=%v, want true/nil", blocked, err)
	}
	if blocked, err := folderDeleteBlocks(context.Background(), pool, svc, stamp, "sub1"); err != nil || !blocked {
		t.Fatalf("descendant folder: blocked=%v err=%v, want true/nil", blocked, err)
	}
	if blocked, err := folderDeleteBlocks(context.Background(), pool, svc, stamp, "fileD"); err != nil || blocked {
		t.Fatalf("outside file: blocked=%v err=%v, want false/nil", blocked, err)
	}
}

// M1: overlapping delete — subfolder already claimed by another
// operation aborts the parent delete before anything is removed.
func TestDeleteFolderTreeOverlapConflict(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {child("sub1", drive.FolderMimeType, "a@example.com")},
		"sub1":  {child("fileC", "text/plain", "a@example.com")},
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{}}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	other := nextDeleteToken()
	if !claimFolderDelete("sub1", other) {
		t.Fatal("claim sub1 failed")
	}
	defer releaseFolderDeleteToken(other, []string{"sub1"})
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svc))
	if rec.Code != http.StatusConflict {
		t.Fatalf("got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	if len(fake.deleted) != 0 {
		t.Fatalf("deleted %v despite overlap conflict", fake.deleted)
	}
	if folderDeleteInProgress("fold1") {
		t.Fatal("fold1 claim not released after conflict abort")
	}
}

// M2: listChildren stops past the budget instead of paging a
// giant folder fully into memory.
func TestListChildrenBudget(t *testing.T) {
	tree := map[string][]map[string]interface{}{"fold1": {}}
	for _, id := range []string{"f1", "f2", "f3", "f4", "f5"} {
		tree["fold1"] = append(tree["fold1"], child(id, "text/plain", "a@example.com"))
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{}}
	svc := fake.service(t)
	out, err := listChildren(context.Background(), svc, "fold1", 2)
	if !errors.Is(err, errTooManyDescendants) {
		t.Fatalf("err=%v, want errTooManyDescendants", err)
	}
	if len(out) > 5 {
		t.Fatalf("out=%d children, budget not enforced", len(out))
	}
}

// M4: unknown-owner descendant without canDelete proof refuses
// the whole delete before anything is removed.
func TestDeleteFolderTreeUnknownOwnerNoProofRefused(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {child("fileX", "text/plain", "")},
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{}, denyCanDelete: true}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svc))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("got %d (%s), want 403", rec.Code, rec.Body.String())
	}
	if len(fake.deleted) != 0 {
		t.Fatalf("deleted %v despite unknown-owner refusal", fake.deleted)
	}
}

// H1 backstop: a descendant moved out of the tree after
// enumeration is skipped, never deleted from its new home; the
// emptied folder still deletes.
func TestDeleteFolderTreeMovedOutDescendantSkipped(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {child("fileB", "text/plain", "a@example.com")},
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{},
		movedOut: map[string][]string{"fileB": {"elsewhere"}}}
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
		if id == "fileB" {
			t.Fatal("moved-out fileB was deleted from its new home")
		}
	}
	if len(fake.deleted) != 1 || fake.deleted[0] != "fold1" {
		t.Fatalf("deleted %v, want [fold1]", fake.deleted)
	}
}

// M3: concurrent same parent+name legs poison both landed claims.
func TestUploadTwinRegistryOverlap(t *testing.T) {
	release1, overlapped1 := acquireUploadTwin("fold1", "a.txt")
	if overlapped1() {
		t.Fatal("single leg reported overlapped")
	}
	release2, overlapped2 := acquireUploadTwin("fold1", "a.txt")
	if !overlapped1() || !overlapped2() {
		t.Fatal("concurrent twin legs not marked overlapped")
	}
	releaseOther, overlappedOther := acquireUploadTwin("fold1", "b.txt")
	if overlappedOther() {
		t.Fatal("different name reported overlapped")
	}
	releaseOther()
	release2()
	release1()
	release3, overlapped3 := acquireUploadTwin("fold1", "a.txt")
	defer release3()
	if overlapped3() {
		t.Fatal("fresh leg after release reported overlapped")
	}
}
