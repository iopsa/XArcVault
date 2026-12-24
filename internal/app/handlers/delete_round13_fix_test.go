package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// --- M1: upload destination registry vs folder delete ---

func TestDeleteFolderTreeUploadInFlightConflict(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {child("sub1", drive.FolderMimeType, "a@example.com")},
		"sub1":  {child("fileC", "text/plain", "a@example.com")},
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{}}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)

	// Upload leg in flight into sub1: the delete must conflict
	// honestly and delete nothing.
	release := registerUploadDest("sub1")
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svc))
	if rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "upload") {
		t.Fatalf("got %d (%s), want 409 upload in progress", rec.Code, rec.Body.String())
	}
	if len(fake.deleted) != 0 {
		t.Fatalf("deleted %v despite upload conflict", fake.deleted)
	}
	if folderDeleteInProgress("fold1") || folderDeleteInProgress("sub1") {
		t.Fatal("claims not released after upload-conflict abort")
	}
	release()

	// After the leg finishes, the same delete proceeds.
	rec = httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svc))
	if rec.Code != http.StatusOK {
		t.Fatalf("after release: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
}

func TestDeleteClaimSnapshotConflictsFinishedUpload(t *testing.T) {
	// Destination in flight at top-claim time conflicts at its
	// enumeration claim even if the leg already finished.
	release := registerUploadDest("subSnap")
	token := nextDeleteToken()
	snapshot, result := claimFolderDeleteTopForTest("foldSnap", token)
	if result != claimOK {
		t.Fatalf("top claim = %v, want claimOK", result)
	}
	defer releaseFolderDeleteToken(token, []string{"foldSnap"})
	release() // leg finished during enumeration
	if got := claimFolderDeleteForTest("subSnap", token, snapshot); got != claimConflictUpload {
		t.Fatalf("descendant claim = %v, want claimConflictUpload", got)
	}
	// Unrelated destination in the snapshot does not conflict.
	if got := claimFolderDeleteForTest("otherSnap", token, snapshot); got != claimOK {
		t.Fatalf("unrelated claim = %v, want claimOK", got)
	}
	releaseFolderDeleteToken(token, []string{"otherSnap"})
}

func TestMutationGateClaimWaitsForMutation(t *testing.T) {
	// A delete claim (gate write side) waits for a mutation
	// holding the read side, then registers.
	mutationGate.RLock()
	done := make(chan deleteClaimResult, 1)
	token := nextDeleteToken()
	go func() { done <- claimFolderDeleteForTest("gateFold", token, nil) }()
	select {
	case result := <-done:
		mutationGate.RUnlock()
		t.Fatalf("claim registered during mutation: %v", result)
	case <-time.After(50 * time.Millisecond):
	}
	mutationGate.RUnlock()
	select {
	case result := <-done:
		if result != claimOK {
			t.Fatalf("claim after mutation = %v, want claimOK", result)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("claim never registered after mutation released the gate")
	}
	releaseFolderDeleteToken(token, []string{"gateFold"})
}

// round13UploadFake is a minimal Drive for upload-leg tests:
// quota, metas, empty lists, resumable upload, deletes.
type round13UploadFake struct {
	srv         *httptest.Server
	mu          sync.Mutex
	deleted     []string
	metas       map[string]map[string]interface{}
	onUpload    func()
	failGetOnce map[string]int
	aboutCalls  atomic.Int32
}

func (f *round13UploadFake) service(t *testing.T) *gdrive.Service {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/about", func(w http.ResponseWriter, r *http.Request) {
		f.aboutCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"storageQuota": map[string]interface{}{"limit": fmt.Sprint(1 << 30), "usage": "0"},
		})
	})
	mux.HandleFunc("/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"files": []map[string]interface{}{}})
	})
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		if r.Method == http.MethodDelete {
			f.mu.Lock()
			f.deleted = append(f.deleted, id)
			f.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		f.mu.Lock()
		if code, ok := f.failGetOnce[id]; ok {
			delete(f.failGetOnce, id)
			f.mu.Unlock()
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": code, "message": "boom"}})
			return
		}
		meta, ok := f.metas[id]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": 404, "message": "not found"}})
			return
		}
		_ = json.NewEncoder(w).Encode(meta)
	})
	mux.HandleFunc("/upload/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("uploadType") == "multipart" {
			// Round 33 M3: files up to one 1MiB chunk
			// upload as a single multipart request.
			size := fakeDriveMultipartMediaSize(r)
			if f.onUpload != nil {
				f.onUpload()
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": "uploaded1", "name": "hello.txt",
				"size": fmt.Sprint(size), "webContentLink": "https://example.com/dl"})
			return
		}
		w.Header().Set("Location", f.srv.URL+"/upload/session1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	})
	mux.HandleFunc("/upload/session1", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if f.onUpload != nil {
			f.onUpload()
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"id": "uploaded1", "name": "hello.txt",
			"size": fmt.Sprint(len(body)), "webContentLink": "https://example.com/dl"})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(f.srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func round13Metas() map[string]map[string]interface{} {
	return map[string]map[string]interface{}{
		"abc": {"id": "abc", "name": "root", "parents": []string{},
			"trashed": false, "mimeType": drive.FolderMimeType},
		"fold0": {"id": "fold0", "name": "mid", "parents": []string{"abc"},
			"trashed": false, "mimeType": drive.FolderMimeType},
		"fold1": {"id": "fold1", "name": "dest", "parents": []string{"fold0"},
			"trashed": false, "mimeType": drive.FolderMimeType},
	}
}

// M1 post-leg: an ancestor delete claim registering during the
// leg (destination itself invisible to that enumeration, so no
// registry conflict) triggers cleanup of the landed file and an
// honest 409, never a success report.
func TestUploadPostLegDeleteClaimCleanup(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	fake := &round13UploadFake{metas: round13Metas()}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", fake.service(t))
	token := nextDeleteToken()
	fake.onUpload = func() {
		// Claim the ancestor mid-leg. The destination fold1 is
		// registered upload-in-flight, but abc is not, so this
		// claim succeeds — exactly the missed-enumeration case.
		if _, result := claimFolderDeleteTopForTest("abc", token); result != claimOK {
			t.Errorf("mid-leg ancestor claim = %v, want claimOK", result)
		}
	}
	defer releaseFolderDeleteToken(token, []string{"abc"})
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, uploadToFolderRequest(t, "fold1", false))
	if rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "removed") {
		t.Fatalf("got %d (%s), want 409 landed file removed", rec.Code, rec.Body.String())
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.deleted) != 1 || fake.deleted[0] != "uploaded1" {
		t.Fatalf("deleted %v, want [uploaded1] cleanup", fake.deleted)
	}
	if uploadDestActive("fold1") {
		t.Fatal("upload destination registration leaked")
	}
}

// M7: an uncertain pre-staging ancestor walk falls through
// (only proven blocked rejects); the upload still succeeds
// once the authoritative checks pass.
func TestUploadAncestorUncertainFallThrough(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	fake := &round13UploadFake{
		metas:       round13Metas(),
		failGetOnce: map[string]int{"fold0": http.StatusInternalServerError},
	}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", fake.service(t))
	// A delete claim somewhere unrelated forces the ancestor
	// walk (fast path would skip it); its first GET fails.
	token := nextDeleteToken()
	if claimFolderDeleteForTest("ghost1", token, nil) != claimOK {
		t.Fatal("claim ghost1 failed")
	}
	defer releaseFolderDeleteToken(token, []string{"ghost1"})
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, uploadToFolderRequest(t, "fold1", true))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d (%s), want 200 after uncertain ancestor fall-through",
			rec.Code, rec.Body.String())
	}
}

// --- M2: shared enumeration budget ---

func TestEnumerateSharedBudgetAcrossParallelFolders(t *testing.T) {
	oldMax := maxDeleteDescendants
	maxDeleteDescendants = 100
	defer func() { maxDeleteDescendants = oldMax }()
	tree := map[string][]map[string]interface{}{}
	for d := 0; d < 20; d++ {
		dir := fmt.Sprintf("dir%02d", d)
		tree["fold1"] = append(tree["fold1"], child(dir, drive.FolderMimeType, "a@example.com"))
		for f := 0; f < 20; f++ {
			tree[dir] = append(tree[dir],
				child(fmt.Sprintf("%s-f%02d", dir, f), "text/plain", "a@example.com"))
		}
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{}}
	svc := fake.service(t)
	// 420 descendants against a shared budget of 100: refused
	// during enumeration, not after retaining a whole level.
	nodes, err := enumerateDescendants(context.Background(), svc, "fold1",
		func([]string) error { return nil })
	if !errors.Is(err, errTooManyDescendants) {
		t.Fatalf("err=%v nodes=%d, want errTooManyDescendants", err, len(nodes))
	}
}

// --- M3: canDelete proof classification + parallelism ---

func TestVerifyCanDeleteClassification(t *testing.T) {
	for _, tc := range []struct {
		status  int
		wantErr bool
	}{
		{http.StatusTooManyRequests, true},
		{http.StatusInternalServerError, true},
		{http.StatusForbidden, false}, // definitive cannot
		{http.StatusNotFound, true},   // visibility: retryable
	} {
		fake := &fakeDeleteDrive{children: map[string][]map[string]interface{}{},
			gone: map[string]bool{}, canDeleteStatus: tc.status}
		svc := fake.service(t)
		ok, err := verifyCanDelete(context.Background(), svc, "fileX")
		if ok {
			t.Fatalf("status %d: ok=true, want false", tc.status)
		}
		if (err != nil) != tc.wantErr {
			t.Fatalf("status %d: err=%v, wantErr=%v", tc.status, err, tc.wantErr)
		}
	}
}

func TestDeleteFolderTreeUnknownOwnerTransientProof502(t *testing.T) {
	oldBackoff := deleteRetryBackoff
	deleteRetryBackoff = 0
	defer func() { deleteRetryBackoff = oldBackoff }()
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {child("fileX", "text/plain", "")},
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{},
		canDeleteStatus: http.StatusTooManyRequests}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svc))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("got %d (%s), want retryable 502, not foreign-owner 403",
			rec.Code, rec.Body.String())
	}
	if len(fake.deleted) != 0 {
		t.Fatalf("deleted %v despite transient proof failure", fake.deleted)
	}
}

func TestVerifyCanDeleteManyParallel(t *testing.T) {
	var cur, maxCur atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		c := cur.Add(1)
		for {
			m := maxCur.Load()
			if c <= m || maxCur.CompareAndSwap(m, c) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		cur.Add(-1)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"capabilities": map[string]interface{}{"canDelete": true}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 64)
	for i := range ids {
		ids[i] = fmt.Sprintf("file%02d", i)
	}
	allowed, err := verifyCanDeleteMany(context.Background(), svc, ids)
	if err != nil || !allowed {
		t.Fatalf("allowed=%v err=%v, want true/nil", allowed, err)
	}
	if maxCur.Load() < 8 {
		t.Fatalf("max concurrent proofs = %d, want parallel (>8)", maxCur.Load())
	}
	if int(maxCur.Load()) > deleteParallelism {
		t.Fatalf("max concurrent proofs = %d exceeds bound %d", maxCur.Load(), deleteParallelism)
	}
}

// --- M5: delete parallelism ---

func TestDeleteFolderTreeParallelDeletes(t *testing.T) {
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{}
	for i := 0; i < 64; i++ {
		tree["fold1"] = append(tree["fold1"],
			child(fmt.Sprintf("file%02d", i), "text/plain", "a@example.com"))
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{},
		deleteDelay: 20 * time.Millisecond}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	start := time.Now()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svc))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if fake.maxDeletes.Load() < 16 {
		t.Fatalf("max concurrent deletes = %d, want >=16 (parallelism %d)",
			fake.maxDeletes.Load(), deleteParallelism)
	}
	// 65 deletes at 20ms: sequential would take 1.3s of delay
	// alone; the pool must finish far inside that.
	if elapsed := time.Since(start); elapsed > 800*time.Millisecond {
		t.Fatalf("delete took %v, parallelism not effective", elapsed)
	}
}

// --- M6: twin recheck after lookup + registry size ---

func TestLandedGatedRecheckAfterLookup(t *testing.T) {
	oldDelay := landedUploadLookupDelay
	landedUploadLookupDelay = 0
	defer func() { landedUploadLookupDelay = oldDelay }()
	now := time.Now()
	twin := acquireUploadTwin("foldX", "x.txt")
	defer twin.Release()
	var lateTwin *uploadTwinHandle
	svc, _ := landedListFake(t, func(call int32, w http.ResponseWriter, r *http.Request) {
		if lateTwin == nil {
			// Twin leg starts DURING the lookup.
			lateTwin = acquireUploadTwin("foldX", "x.txt")
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"files": []map[string]interface{}{{
				"id": "new1", "name": "x.txt", "size": "5",
				"parents": []string{"foldX"}, "trashed": false,
				"mimeType":       "text/plain",
				"createdTime":    now.UTC().Format(time.RFC3339Nano),
				"webContentLink": "https://example.com/dl",
			}}})
	})
	defer func() {
		if lateTwin != nil {
			lateTwin.Release()
		}
		uploadTwinRegistry.Lock()
		delete(uploadTwinRegistry.byKey, uploadTwinKey{"foldX", "x.txt"})
		uploadTwinRegistry.Unlock()
	}()
	snap := landedSnapshot{ids: map[string]struct{}{}, complete: true}
	got := lookupLandedUploadGated(context.Background(), svc, "foldX", "x.txt", 5,
		now.Add(-time.Minute), snap, twin)
	if got != nil {
		t.Fatalf("claimed %v despite twin starting during lookup", got.Id)
	}
}

func TestUploadTwinRegistrySizeBounded(t *testing.T) {
	oldMax := uploadTwinRegistryMax
	uploadTwinRegistryMax = 4
	defer func() { uploadTwinRegistryMax = oldMax }()
	// Clean slate for the keys used here.
	uploadTwinRegistry.Lock()
	saved := uploadTwinRegistry.byKey
	uploadTwinRegistry.byKey = map[uploadTwinKey]*uploadTwinEntry{}
	uploadTwinRegistry.Unlock()
	defer func() {
		uploadTwinRegistry.Lock()
		uploadTwinRegistry.byKey = saved
		uploadTwinRegistry.Unlock()
		resetUploadTwinOverflowForTest()
	}()
	// Round 39: young tombstones are not evicted for
	// size. Round 42: the cap is hard instead -- past
	// it new keys go detached (overlapped, unretained)
	// rather than growing the registry for the whole
	// TTL window, so 20 fresh legs retain exactly the
	// cap of 4 and the detached legs' successor window
	// is the global poison horizon.
	var detached *uploadTwinHandle
	for i := 0; i < 20; i++ {
		h := acquireUploadTwin("foldSize", fmt.Sprintf("f%d.txt", i))
		if i >= 4 && !h.Overlapped() {
			t.Fatalf("leg %d past hard cap not overlapped", i)
		}
		detached = h
		h.Release()
	}
	_ = detached
	uploadTwinRegistry.Lock()
	n := len(uploadTwinRegistry.byKey)
	uploadTwinRegistry.Unlock()
	if n != 4 {
		t.Fatalf("registry holds %d entries, want hard cap 4", n)
	}
	succ := acquireUploadTwin("foldSize", "f19.txt")
	defer succ.Release()
	if !succ.Overlapped() {
		t.Fatal("successor of detached leg not poisoned")
	}
}

// --- lows ---

func TestFolderHasOutsideChildrenFullPagination(t *testing.T) {
	// Page 1: only delete-set members. Page 2: an outside
	// child the old single-page check would have missed.
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pageToken") == "" {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"files": []map[string]interface{}{
					{"id": "in1"}, {"id": "in2"}},
				"nextPageToken": "p2"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"files": []map[string]interface{}{{"id": "outside1"}}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"in1": true, "in2": true}
	has, err := folderHasOutsideChildren(context.Background(), svc, "fold1", allowed)
	if err != nil || !has {
		t.Fatalf("has=%v err=%v, want true/nil (outside child on page 2)", has, err)
	}
	allowed["outside1"] = true
	has, err = folderHasOutsideChildren(context.Background(), svc, "fold1", allowed)
	if err != nil || has {
		t.Fatalf("has=%v err=%v, want false/nil (all in delete set)", has, err)
	}
}

func TestPickLandedUploadDedupesSameID(t *testing.T) {
	now := time.Now()
	mk := func(id string) *gdrive.File {
		return &gdrive.File{Id: id, Name: "hello.txt", Size: 5,
			Parents: []string{"abc"}, MimeType: "text/plain",
			CreatedTime: now.UTC().Format(time.RFC3339Nano)}
	}
	got := pickLandedUpload([]*gdrive.File{mk("a"), mk("a")},
		"abc", "hello.txt", 5, now.Add(-time.Minute), nil)
	if got == nil || got.Id != "a" {
		t.Fatalf("duplicate same-id candidate = %v, want claim a", got)
	}
}

func TestStaticEmptyETagSentinelIfMatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.js")
	if err := os.WriteFile(path, []byte("console.log(1);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, ifMatch := range []string{",", "", `""`, " , "} {
		req := httptest.NewRequest("GET", "/app.js", nil)
		req.Header.Set("Range", "bytes=0-3")
		req.Header.Set("If-Match", ifMatch)
		rec := httptest.NewRecorder()
		serveStaticFile(rec, req, path, "public")
		if rec.Code != http.StatusPreconditionFailed {
			t.Fatalf("Range + If-Match %q: got %d, want 412 (empty sentinel must not match)",
				ifMatch, rec.Code)
		}
	}
}

func TestCredentialScanBound(t *testing.T) {
	oldEntries := maxCredentialScanEntries
	maxCredentialScanEntries = 4
	defer func() { maxCredentialScanEntries = oldEntries }()
	dir := t.TempDir()
	for i := 0; i < 10; i++ {
		name := filepath.Join(dir, fmt.Sprintf("sa%d.json", i))
		if err := os.WriteFile(name, []byte(
			`{"type":"service_account","client_email":"a@example.com"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := scanServiceAccountsForDeleteDir(dir, "a@example.com"); err == nil {
		t.Fatal("scan past entry bound succeeded, want fail-closed error")
	}
	// Within bound: matched paths returned, staging revalidates.
	maxCredentialScanEntries = oldEntries
	matched, err := scanServiceAccountsForDeleteDir(dir, "a@example.com")
	if err != nil || len(matched) != 10 {
		t.Fatalf("matched=%d err=%v, want 10/nil", len(matched), err)
	}
	// A matched file swapped for another account must not stage.
	if err := os.WriteFile(matched[0], []byte(
		`{"type":"service_account","client_email":"b@example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stageMatchedServiceAccounts(dir, "a@example.com",
		matched, drive.ReadServiceAccountCandidate); err == nil {
		t.Fatal("staging a swapped credential succeeded, want error")
	}
	// Nothing was staged aside permanently: all files restored.
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 10 {
		t.Fatalf("dir holds %d entries err=%v, want 10 restored", len(entries), err)
	}
}

// Low: a short body through a cached shortcut resolution evicts
// the cache entry instead of repeating the truncated answer.
func TestDownloadShortcutShortBodyEvictsCache(t *testing.T) {
	cfg := testConfig(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		if r.URL.Query().Get("alt") == "media" {
			// Promise 10 bytes, deliver 5.
			w.Header().Set("Content-Length", "10")
			_, _ = io.WriteString(w, "hello")
			return
		}
		switch id {
		case "abc":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": "abc", "name": "root", "parents": []string{},
				"trashed": false, "mimeType": drive.FolderMimeType})
		case "short1":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": "short1", "name": "link", "parents": []string{"abc"},
				"trashed": false, "mimeType": shortcutMimeType,
				"shortcutDetails": map[string]interface{}{
					"targetId": "target1", "targetMimeType": "text/plain"}})
		case "target1":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": "target1", "name": "real.txt", "parents": []string{"abc"},
				"trashed": false, "mimeType": "text/plain", "size": "10"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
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
	drive.ClearFindCache()
	defer drive.ClearFindCache()
	clearShortcutCache()
	defer clearShortcutCache()

	// Round 34: a short body proven at peek is an honest
	// 502 (not a truncated 200), and the resolution cached
	// during THIS full download is evicted too.
	rec := httptest.NewRecorder()
	Download(cfg, pool).ServeHTTP(rec, downloadReq("short1", ""))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("first download code %d, want 502", rec.Code)
	}
	key := shortcutCacheKey{pool: pool, stamp: pool.CaptureHealthStamp("a@example.com"),
		root: cfg.RootFolderID(), id: "short1"}
	if _, ok := shortcutCacheGet(key); ok {
		t.Fatal("shortcut cache not evicted after short body on full download")
	}
}

// Performance pass: the reflection-free listing encoder must
// produce byte-identical output to encoding/json (HTML
// escaping, omitempty, null pointers, invalid UTF-8).
func TestEncodeFilesPayloadMatchesEncodingJSON(t *testing.T) {
	size := int64(42)
	modified := "2026-12-19T00:00:00.000Z"
	url := "/api/download/x<1>&"
	owner := "a@example.com"
	payloads := []interface{}{
		filesListResponse{
			CurrentFolder: "abc<>&\"\\\n\t\x01\xff\u2028",
			IsRoot:        true,
			Files: []fileItem{
				{ID: "f1", Name: "a<b>&\"c\\\n\xff\u2029.txt", MimeType: "text/plain",
					Size: &size, ModifiedTime: &modified, DownloadURL: &url, Owner: &owner},
				{ID: "d1", Name: "folder", IsFolder: true, MimeType: drive.FolderMimeType},
			},
			Truncated: true, TruncatedReason: "error",
			TruncatedDetail: "Refresh <now>", PoolReloadDegraded: true,
		},
		filesListResponse{CurrentFolder: "abc", Files: []fileItem{}},
		rootUnconfiguredResponse{CurrentFolder: "abc", IsRoot: true,
			Files: []fileItem{}, Message: "none <yet>", ReloadDirty: true},
	}
	for i, payload := range payloads {
		var buf bytes.Buffer
		if !encodeFilesPayload(&buf, payload) {
			t.Fatalf("payload %d not encoded", i)
		}
		want, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if buf.String() != string(want)+"\n" {
			t.Fatalf("payload %d mismatch:\n got %s\nwant %s", i, buf.String(), want)
		}
	}
}
