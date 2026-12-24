package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// fakeDeleteDrive records DELETE calls and serves children listings
// from a static tree: parentID -> child file JSON objects.
// fakeGoneMu guards every fake's gone map (round 41
// race gate): the map is shared across fakes (same
// tree, different owner services) but each fake has
// its own mu, so parallel deletes through two fakes
// raced on the shared map.
var fakeGoneMu sync.Mutex

type fakeDeleteDrive struct {
	mu       sync.Mutex
	deleted  []string
	children map[string][]map[string]interface{}
	failIDs  map[string]bool
	// gone is shared across fakes (same tree, different owner
	// services): a deleted id disappears from every listing,
	// like real Drive (round 11 empty-check re-lists).
	gone map[string]bool
	// denyCanDelete makes capabilities/canDelete false;
	// movedOut overrides GET parents (item left the tree).
	denyCanDelete bool
	movedOut      map[string][]string
	// canDeleteStatus, when non-zero, fails capabilities GETs
	// with that status (round 13 M3 transient proof).
	canDeleteStatus int
	// deleteDelay + concurrency counters (round 13 M5).
	deleteDelay time.Duration
	curDeletes  atomic.Int32
	maxDeletes  atomic.Int32
	// listHook runs after a children listing is built
	// (round 14: move a subfolder out mid-delete).
	listHook func(parent string)
	// deleteAttempts counts DELETE calls incl. failures.
	deleteAttempts atomic.Int32
	// deleteHook runs after a successful DELETE (round 33:
	// move a subtree/top out mid-delete-phase).
	deleteHook func(id string)
	// failGetIDs fails GETs for an id with a status (round
	// 33: top parents fetch failure).
	failGetIDs map[string]int
	// listStatus, when non-zero, fails every list call
	// with that status + reason (round 35 auth tests).
	listStatus int
	listReason string
	// listFailFirst fails the first N list calls with
	// 500 (round 35 transient-retry tests).
	listFailFirst atomic.Int32
	// cannotSeeParents: any list query naming one of
	// these parents is refused whole with 403
	// insufficientFilePermissions (round 36: batch
	// chunk refused for one cannot-see parent).
	cannotSeeParents map[string]bool
	// listCalls / getCalls count Drive calls (round 36
	// fallback-cost assertions).
	listCalls atomic.Int32
	getCalls  atomic.Int32
	// listDelay slows every list call (round 38 M1/M4
	// latency scenarios).
	listDelay time.Duration
}

// parseParentsQuery extracts every 'id' in parents term
// from a Drive list query (single or OR batch, round 35).
func parseParentsQuery(q string) []string {
	var out []string
	for {
		i := strings.Index(q, "'")
		if i < 0 {
			return out
		}
		q = q[i+1:]
		j := strings.Index(q, "'")
		if j < 0 {
			return out
		}
		out = append(out, q[:j])
		q = q[j+1:]
		if !strings.HasPrefix(q, " in parents") {
			return out
		}
		q = q[len(" in parents"):]
	}
}

func (f *fakeDeleteDrive) service(t *testing.T) *gdrive.Service {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		f.listCalls.Add(1)
		if f.listDelay > 0 {
			time.Sleep(f.listDelay)
		}
		if f.listFailFirst.Load() > 0 && f.listFailFirst.Add(-1) >= 0 {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": 500, "message": "boom"},
			})
			return
		}
		if f.listStatus != 0 {
			w.WriteHeader(f.listStatus)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{
					"code": f.listStatus, "message": "boom",
					"errors": []map[string]interface{}{
						{"reason": f.listReason, "message": "boom"},
					},
				},
			})
			return
		}
		// Round 35: batch OR-parents queries list the
		// children of every named parent, each child once
		// with its parents field, like real Drive.
		parents := parseParentsQuery(r.URL.Query().Get("q"))
		f.mu.Lock()
		cannotSee := false
		for _, parent := range parents {
			if f.cannotSeeParents[parent] {
				cannotSee = true
			}
		}
		f.mu.Unlock()
		if cannotSee {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{
					"code": 403, "message": "cannot see",
					"errors": []map[string]interface{}{
						{"reason": "insufficientFilePermissions", "message": "cannot see"},
					},
				},
			})
			return
		}
		f.mu.Lock()
		fakeGoneMu.Lock()
		files := []map[string]interface{}{}
		byID := map[string]map[string]interface{}{}
		for _, parent := range parents {
			for _, c := range f.children[parent] {
				id, _ := c["id"].(string)
				if f.gone[id] {
					continue
				}
				actual := []string{parent}
				if override, ok := f.movedOut[id]; ok {
					stillHere := false
					for _, p := range override {
						if p == parent {
							stillHere = true
						}
					}
					if !stillHere {
						continue
					}
					actual = override
				}
				if entry, ok := byID[id]; ok {
					merged := entry["parents"].([]string)
					for _, p := range actual {
						found := false
						for _, q := range merged {
							if q == p {
								found = true
							}
						}
						if !found {
							merged = append(merged, p)
						}
					}
					entry["parents"] = merged
					continue
				}
				entry := make(map[string]interface{}, len(c)+1)
				for k, v := range c {
					entry[k] = v
				}
				entry["parents"] = append([]string(nil), actual...)
				byID[id] = entry
				files = append(files, entry)
			}
		}
		fakeGoneMu.Unlock()
		f.mu.Unlock()
		if f.listHook != nil {
			for _, parent := range parents {
				f.listHook(parent)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"files": files})
	})
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			f.getCalls.Add(1)
		}
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		if r.Method == http.MethodDelete {
			f.deleteAttempts.Add(1)
			cur := f.curDeletes.Add(1)
			for {
				max := f.maxDeletes.Load()
				if cur <= max || f.maxDeletes.CompareAndSwap(max, cur) {
					break
				}
			}
			if f.deleteDelay > 0 {
				time.Sleep(f.deleteDelay)
			}
			f.curDeletes.Add(-1)
			if f.failIDs[id] {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"error": map[string]interface{}{"code": 500, "message": "boom"},
				})
				return
			}
			f.mu.Lock()
			f.deleted = append(f.deleted, id)
			if f.gone != nil {
				fakeGoneMu.Lock()
				f.gone[id] = true
				fakeGoneMu.Unlock()
			}
			f.mu.Unlock()
			if f.deleteHook != nil {
				f.deleteHook(id)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if code, ok := f.failGetIDs[id]; ok {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": code, "message": "boom"},
			})
			return
		}
		if f.canDeleteStatus != 0 &&
			strings.Contains(r.URL.Query().Get("fields"), "capabilities") {
			w.WriteHeader(f.canDeleteStatus)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": f.canDeleteStatus, "message": "boom"},
			})
			return
		}
		// GET: parentage + capabilities probes (round 12).
		f.mu.Lock()
		fakeGoneMu.Lock()
		parents := []string{}
		for parent, children := range f.children {
			for _, c := range children {
				if id2, _ := c["id"].(string); id2 == id && !f.gone[id] {
					parents = append(parents, parent)
				}
			}
		}
		gone := f.gone[id]
		override, hasOverride := f.movedOut[id]
		fakeGoneMu.Unlock()
		f.mu.Unlock()
		if gone {
			http.NotFound(w, r)
			return
		}
		if hasOverride {
			parents = override
		} else if len(parents) == 0 {
			// Top folder of a delete: it sits under the
			// archive root (round 33: delete refuses a
			// top with no parents, so the fake must
			// report one like real Drive). Only folders
			// of the tree get this default (round 34):
			// an unknown id (e.g. a moved-out top's new
			// parent outside the archive) has no parent
			// chain to the root.
			f.mu.Lock()
			_, isTreeFolder := f.children[id]
			f.mu.Unlock()
			if isTreeFolder {
				parents = []string{"abc"}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"id": id, "parents": parents,
			"capabilities": map[string]interface{}{"canDelete": !f.denyCanDelete},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func child(id, mime, owner string) map[string]interface{} {
	return map[string]interface{}{
		"id": id, "mimeType": mime,
		"owners": []map[string]interface{}{{"emailAddress": owner}},
	}
}

// Round 10 H1: folder delete must delete cross-owner descendants via
// their owner accounts, deepest first, folder last.
func TestDeleteFolderTreeCrossOwner(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {
			child("fileB", "text/plain", "b@example.com"),
			child("sub1", drive.FolderMimeType, "a@example.com"),
		},
		"sub1": {child("fileC", "text/plain", "b@example.com")},
	}
	gone := map[string]bool{}
	fakeA := &fakeDeleteDrive{children: tree, gone: gone}
	fakeB := &fakeDeleteDrive{children: tree, gone: gone}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	pool.SetClient("b@example.com", fakeB.service(t))

	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	found := &drive.Found{Service: svcA, Email: "a@example.com",
		File:  &gdrive.File{Id: "fold1", MimeType: drive.FolderMimeType, Owners: []*gdrive.User{{EmailAddress: "a@example.com"}}},
		Stamp: pool.CaptureHealthStamp("a@example.com")}
	deleteFolderTree(cfg, pool, rec, req, "fold1", found)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	// b's files deleted via b's service only.
	if len(fakeB.deleted) != 2 {
		t.Fatalf("b deleted %v, want fileB+fileC", fakeB.deleted)
	}
	// a deleted subfolder then the folder itself, in that order.
	if len(fakeA.deleted) != 2 || fakeA.deleted[0] != "sub1" || fakeA.deleted[1] != "fold1" {
		t.Fatalf("a deleted %v, want [sub1 fold1]", fakeA.deleted)
	}
}

// A descendant owned outside the pool refuses the whole delete
// before anything is removed (no orphaning).
func TestDeleteFolderTreeForeignOwnerRefused(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {child("fileX", "text/plain", "outsider@example.com")},
	}
	fakeA := &fakeDeleteDrive{children: tree}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	found := &drive.Found{Service: svcA, Email: "a@example.com",
		File:  &gdrive.File{Id: "fold1", MimeType: drive.FolderMimeType, Owners: []*gdrive.User{{EmailAddress: "a@example.com"}}},
		Stamp: pool.CaptureHealthStamp("a@example.com")}
	deleteFolderTree(cfg, pool, rec, req, "fold1", found)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("got %d (%s), want 403", rec.Code, rec.Body.String())
	}
	if len(fakeA.deleted) != 0 {
		t.Fatalf("deleted %v despite refusal", fakeA.deleted)
	}
}

// Partial failure: folder kept, honest 502 with counts.
func TestDeleteFolderTreePartialFailureKeepsFolder(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {child("fileB", "text/plain", "b@example.com")},
	}
	gone := map[string]bool{}
	fakeA := &fakeDeleteDrive{children: tree, gone: gone}
	fakeB := &fakeDeleteDrive{children: tree, gone: gone, failIDs: map[string]bool{"fileB": true}}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	pool.SetClient("b@example.com", fakeB.service(t))
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	found := &drive.Found{Service: svcA, Email: "a@example.com",
		File:  &gdrive.File{Id: "fold1", MimeType: drive.FolderMimeType, Owners: []*gdrive.User{{EmailAddress: "a@example.com"}}},
		Stamp: pool.CaptureHealthStamp("a@example.com")}
	deleteFolderTree(cfg, pool, rec, req, "fold1", found)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("got %d (%s), want 502", rec.Code, rec.Body.String())
	}
	if len(fakeA.deleted) != 0 {
		t.Fatalf("folder deleted despite partial failure: %v", fakeA.deleted)
	}
}

// Round 11 H1 nested: fileB (owner B) inside sub1 (owner A) fails to
// delete -> sub1 and fold1 must NOT be deleted (that would orphan
// fileB to B's My Drive root). Shallower levels stop.
func TestDeleteFolderTreeNestedPartialFailureKeepsParents(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {child("sub1", drive.FolderMimeType, "a@example.com")},
		"sub1":  {child("fileB", "text/plain", "b@example.com")},
	}
	gone := map[string]bool{}
	fakeA := &fakeDeleteDrive{children: tree, gone: gone}
	fakeB := &fakeDeleteDrive{children: tree, gone: gone, failIDs: map[string]bool{"fileB": true}}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	pool.SetClient("b@example.com", fakeB.service(t))
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	found := &drive.Found{Service: svcA, Email: "a@example.com",
		File:  &gdrive.File{Id: "fold1", MimeType: drive.FolderMimeType, Owners: []*gdrive.User{{EmailAddress: "a@example.com"}}},
		Stamp: pool.CaptureHealthStamp("a@example.com")}
	deleteFolderTree(cfg, pool, rec, req, "fold1", found)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("got %d (%s), want 502", rec.Code, rec.Body.String())
	}
	if len(fakeA.deleted) != 0 {
		t.Fatalf("parent folders deleted despite nested failure (orphaning): %v", fakeA.deleted)
	}
	if folderDeleteInProgress("fold1") || folderDeleteInProgress("sub1") {
		t.Fatal("delete registry not released after partial failure")
	}
}

// Round 11 M3: top folder owned outside pool refused before contents.
func TestDeleteFolderTreeForeignTopOwnerRefused(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {child("fileA", "text/plain", "a@example.com")},
	}
	fakeA := &fakeDeleteDrive{children: tree, gone: map[string]bool{}}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	found := &drive.Found{Service: svcA, Email: "a@example.com",
		File:  &gdrive.File{Id: "fold1", MimeType: drive.FolderMimeType, Owners: []*gdrive.User{{EmailAddress: "outsider@example.com"}}},
		Stamp: pool.CaptureHealthStamp("a@example.com")}
	deleteFolderTree(cfg, pool, rec, req, "fold1", found)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("got %d (%s), want 403", rec.Code, rec.Body.String())
	}
	if len(fakeA.deleted) != 0 {
		t.Fatalf("contents deleted despite foreign top owner: %v", fakeA.deleted)
	}
}
