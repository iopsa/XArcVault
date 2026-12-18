package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"xarcvault/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// fakeDeleteDrive records DELETE calls and serves children listings
// from a static tree: parentID -> child file JSON objects.
type fakeDeleteDrive struct {
	mu       sync.Mutex
	deleted  []string
	children map[string][]map[string]interface{}
	failIDs  map[string]bool
}

func (f *fakeDeleteDrive) service(t *testing.T) *gdrive.Service {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		parent := strings.Split(strings.TrimPrefix(q, "'"), "'")[0]
		files := f.children[parent]
		if files == nil {
			files = []map[string]interface{}{}
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"files": files})
	})
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		if r.Method == http.MethodDelete {
			if f.failIDs[id] {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"error": map[string]interface{}{"code": 500, "message": "boom"},
				})
				return
			}
			f.mu.Lock()
			f.deleted = append(f.deleted, id)
			f.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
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
	fakeA := &fakeDeleteDrive{children: tree}
	fakeB := &fakeDeleteDrive{children: tree}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	pool.SetClient("b@example.com", fakeB.service(t))

	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	found := &drive.Found{Service: svcA, Email: "a@example.com",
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
	fakeA := &fakeDeleteDrive{children: tree}
	fakeB := &fakeDeleteDrive{children: tree, failIDs: map[string]bool{"fileB": true}}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	pool.SetClient("b@example.com", fakeB.service(t))
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	found := &drive.Found{Service: svcA, Email: "a@example.com",
		Stamp: pool.CaptureHealthStamp("a@example.com")}
	deleteFolderTree(cfg, pool, rec, req, "fold1", found)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("got %d (%s), want 502", rec.Code, rec.Body.String())
	}
	if len(fakeA.deleted) != 0 {
		t.Fatalf("folder deleted despite partial failure: %v", fakeA.deleted)
	}
}
