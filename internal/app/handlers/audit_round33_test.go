package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

// Round 33 HIGH: a subtree moved out DURING the delete phase
// (after the pre-delete chain verification) leaves the delete
// set at the next sub-batch re-verification and is preserved,
// counted as skipped.
func TestRound33DeleteMovedOutDuringDeletePhase(t *testing.T) {
	oldBatch, oldInterval := deleteSubBatchSize, deleteReverifyInterval
	deleteSubBatchSize, deleteReverifyInterval = 1, 0
	defer func() { deleteSubBatchSize, deleteReverifyInterval = oldBatch, oldInterval }()
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {
			child("fileA", "text/plain", "a@example.com"),
			child("sub1", drive.FolderMimeType, "a@example.com"),
		},
		"sub1": {
			child("fileC", "text/plain", "a@example.com"),
			child("fileD", "text/plain", "a@example.com"),
		},
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{},
		movedOut: map[string][]string{}}
	// Once the first file is deleted, sub1 is moved out of
	// the tree (external Drive UI): its remaining files must
	// not be deleted from their new home.
	fake.deleteHook = func(id string) {
		if id == "fileA" {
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
		if id == "sub1" || id == "fileC" || id == "fileD" {
			t.Fatalf("moved-out subtree item %s deleted (deleted=%v)", id, fake.deleted)
		}
	}
	if len(fake.deleted) != 2 {
		t.Fatalf("deleted %v, want fileA+fold1", fake.deleted)
	}
	if !strings.Contains(rec.Body.String(), `"skipped":3`) {
		t.Fatalf("body %s, want skipped:3 (sub1+fileC+fileD)", rec.Body.String())
	}
}

// Round 33 HIGH: top parents unobtainable aborts 502 BEFORE
// claiming/deleting, instead of silently disabling the
// move-out check.
func TestRound33DeleteTopParentsFetchFails(t *testing.T) {
	oldBackoff := deleteRetryBackoff
	deleteRetryBackoff = 0
	defer func() { deleteRetryBackoff = oldBackoff }()
	cfg := testConfig(t)
	tree := map[string][]map[string]interface{}{
		"fold1": {child("fileA", "text/plain", "a@example.com")},
	}
	fake := &fakeDeleteDrive{children: tree, gone: map[string]bool{},
		failGetIDs: map[string]int{"fold1": http.StatusInternalServerError}}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svc))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("got %d (%s), want 502", rec.Code, rec.Body.String())
	}
	if len(fake.deleted) != 0 {
		t.Fatalf("deleted %v despite unverifiable top", fake.deleted)
	}
	if folderDeleteInProgress("fold1") {
		t.Fatal("claim leaked after top-parents abort")
	}
}

// Round 33 M1: lockMutationGateChecked terminates under
// registry churn (bounded optimistic retries + in-gate
// fallback), and acquiring the read side honours ctx.
func TestRound33LockMutationGateBounded(t *testing.T) {
	cfg := testConfig(t)
	fake := &round13UploadFake{metas: round13Metas()}
	pool := drive.NewPool(cfg)
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	stamp := pool.CaptureHealthStamp("a@example.com")

	stop := make(chan struct{})
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			token := nextDeleteToken()
			id := fmt.Sprintf("churn%d", i%8)
			if claimFolderDeleteForTest(id, token, nil) == claimOK {
				releaseFolderDeleteToken(token, []string{id})
			}
			time.Sleep(time.Millisecond)
		}
	}()
	defer close(stop)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		release, blocked, err := lockMutationGateChecked(ctx, pool, svc, stamp, "fold1")
		if release != nil {
			release()
		}
		if blocked {
			done <- fmt.Errorf("blocked")
			return
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("lockMutationGateChecked under churn: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("lockMutationGateChecked starved under registry churn")
	}

	// ctx-aware read acquisition behind a held writer.
	mutationGate.Lock()
	cctx, ccancel := context.WithCancel(context.Background())
	acqDone := make(chan error, 1)
	go func() {
		_, err := acquireMutationGateRead(cctx)
		acqDone <- err
	}()
	ccancel()
	select {
	case err := <-acqDone:
		if err == nil {
			t.Fatal("acquireMutationGateRead ignored ctx cancellation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("acquireMutationGateRead pinned past ctx cancellation")
	}
	mutationGate.Unlock()
	// The abandoned goroutine must release once it acquires:
	// a fresh write lock proves nothing leaked.
	mutationGate.Lock()
	mutationGate.Unlock()
}

// Round 33 M4: definitive quota refusal on the first account
// retries the leg on another pooled account.
func TestRound33UploadRetryOtherAccountOnQuota(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	uploadTwinRegistry.Lock()
	delete(uploadTwinRegistry.byKey, uploadTwinKey{"abc", "hello.txt"})
	uploadTwinRegistry.Unlock()
	fakeA := &round10FakeDrive{uploadStatus: http.StatusForbidden}
	fakeB := &round10FakeDrive{}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", newRound10FakeDrive(t, fakeA))
	pool.SetClient("b@example.com", newRound10FakeDrive(t, fakeB))
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, uploadRequest(t, []byte("hello"), false))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d (%s), want 200 via retry account", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "b@example.com") {
		t.Fatalf("body %s, want account_used b@example.com", rec.Body.String())
	}
	if !fakeA.uploadAttempted.Load() {
		t.Fatal("first account leg never attempted")
	}
}

// Round 33 M4 classification: only definitive quota/auth
// failures retry; ambiguous and other 4xx do not.
func TestRound33DefinitiveQuotaAuthClassification(t *testing.T) {
	mk := func(code int, reason string) error {
		e := &googleapi.Error{Code: code, Message: reason}
		if reason != "" {
			e.Errors = []googleapi.ErrorItem{{Reason: reason}}
		}
		return e
	}
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{mk(403, "storageQuotaExceeded"), true},
		{mk(401, ""), true},
		{mk(403, "authError"), true},
		{mk(403, "insufficientFilePermissions"), true},
		{mk(403, "forbidden"), false},
		{mk(400, "badRequest"), false},
		{mk(404, "notFound"), false},
		{mk(500, ""), false},
		{mk(429, ""), false},
		{mk(308, ""), false},
		{nil, false},
	} {
		if got := isDefinitiveQuotaAuthUploadError(tc.err); got != tc.want {
			t.Errorf("isDefinitiveQuotaAuthUploadError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
	// 308 is ambiguous (landed lookup), never a blind retry.
	if !isAmbiguousDriveUploadError(mk(308, "")) {
		t.Error("308 must be ambiguous")
	}
}

// Round 33 low: Range parsing — invalid ignored, overflow
// clamped, unsatisfiable still invalid(416).
func TestRound33ParseRange(t *testing.T) {
	for _, tc := range []struct {
		hdr              string
		total            int64
		present, invalid bool
		start, end       int64
	}{
		{"bytes=0-4", 5, true, false, 0, 4},
		{"bytes=0-99999999999999999999999", 5, true, false, 0, 4},
		{"bytes=-99999999999999999999999", 5, true, false, 0, 4},
		{"bytes=-2", 5, true, false, 3, 4},
		{"bytes=99999999999999999999999-", 5, false, true, 0, 0},
		{"bytes=5-", 5, false, true, 0, 0},
		{"bytes=0-", 0, false, true, 0, 0},
		{"bytes=foo", 5, false, false, 0, 0},
		{"items=0-1", 5, false, false, 0, 0},
		{"bytes=3-1", 5, false, false, 0, 0},
		{"bytes=-0", 5, false, false, 0, 0},
		{"bytes=-", 5, false, false, 0, 0},
		{"", 5, false, false, 0, 0},
	} {
		rng, present, invalid := parseRange(tc.hdr, tc.total)
		if present != tc.present || invalid != tc.invalid {
			t.Errorf("parseRange(%q,%d) present=%v invalid=%v, want %v/%v",
				tc.hdr, tc.total, present, invalid, tc.present, tc.invalid)
			continue
		}
		if present && (rng.start != tc.start || rng.end != tc.end) {
			t.Errorf("parseRange(%q,%d) = %d-%d, want %d-%d",
				tc.hdr, tc.total, rng.start, rng.end, tc.start, tc.end)
		}
	}
}

// Round 33 low: CreateFolder must not return a same-name
// folder that is itself being deleted as success.
func TestRound33CreateFolderExistingBeingDeleted409(t *testing.T) {
	cfg := testConfig(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"files": []map[string]interface{}{{"id": "ex1", "name": "docs"}},
		})
	})
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"id": "abc", "name": "root", "parents": []string{},
			"trashed": false, "mimeType": drive.FolderMimeType,
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)
	token := nextDeleteToken()
	if claimFolderDeleteForTest("ex1", token, nil) != claimOK {
		t.Fatal("claim ex1 failed")
	}
	defer releaseFolderDeleteToken(token, []string{"ex1"})

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("name", "docs")
	_ = mw.WriteField("parent_id", "abc")
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/api/folder", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	CreateFolder(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("got %d (%s), want 409 for folder being deleted", rec.Code, rec.Body.String())
	}
}

// Round 33 low: toFileItem first known owner + size 0.
func TestRound33ToFileItemOwnerAndSize(t *testing.T) {
	item := toFileItem(&gdrive.File{
		Id: "f1", Name: "empty.txt", MimeType: "text/plain", Size: 0,
		Owners: []*gdrive.User{{EmailAddress: ""}, {EmailAddress: "B@Example.com"}},
	})
	if item.Owner == nil || *item.Owner != "b@example.com" {
		t.Fatalf("owner = %v, want b@example.com", item.Owner)
	}
	if item.Size == nil || *item.Size != 0 {
		t.Fatalf("size = %v, want 0 (not null)", item.Size)
	}
	native := toFileItem(&gdrive.File{
		Id: "f2", Name: "doc", MimeType: "application/vnd.google-apps.document",
	})
	if native.Size != nil {
		t.Fatalf("native size = %v, want null", *native.Size)
	}
}

// Round 33 low: malformed part Content-Type rejected before
// staging/quota probing.
func TestRound33UploadMimeValidatedBeforeStaging(t *testing.T) {
	t.Setenv("UPLOAD_TMP_DIR", t.TempDir())
	cfg := testConfig(t)
	fake, svc := newFakeUploadDrive(t, 1<<30)
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", svc)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	hdr := make(textproto.MIMEHeader)
	hdr.Set("Content-Disposition", `form-data; name="file"; filename="hello.txt"`)
	hdr.Set("Content-Type", "not a mime type")
	part, err := mw.CreatePart(hdr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte("hello"))
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/api/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("got %d (%s), want 400", rec.Code, rec.Body.String())
	}
	if fake.aboutCalls.Load() != 0 {
		t.Fatal("quota probed for a request with invalid mime")
	}
	if fake.uploaded.Load() != 0 {
		t.Fatal("upload reached Drive despite invalid mime")
	}
}

// Round 33 low: disk staging snapshot generation guard — a
// promise/staged change during statfs forces a re-check.
func TestRound33DiskReservationGenerationGuard(t *testing.T) {
	oldFn := diskSpaceFn
	defer func() { diskSpaceFn = oldFn }()
	other := newDiskStagingReservation("/tmp")
	defer other.release()
	other.promised = 80
	var calls atomic.Int32
	diskSpaceFn = func(dir string) (int64, int64, error) {
		if calls.Add(1) == 1 {
			// Another upload stages its promised
			// bytes while our statfs runs: avail
			// snapshot (100) still includes them,
			// unwritten shrinks to 0.
			diskStagingMu.Lock()
			other.staged = 80
			diskStagingGen++
			diskStagingMu.Unlock()
		}
		return 100, 100, nil
	}
	d := newDiskStagingReservation("/tmp")
	defer d.release()
	if err := d.reserveInitial(80); err != nil {
		t.Fatalf("reserveInitial: %v", err)
	}
	if calls.Load() < 2 {
		t.Fatalf("statfs calls = %d, want retry after generation change", calls.Load())
	}
}

// Round 33 low, updated round 39: twin registry prune
// removes only EXPIRED tombstones; young tombstones are
// never evicted for size (a successor inside the
// tombstone window must stay poisoned), so the registry
// may exceed its cap until they expire.
func TestRound33TwinPruneOldestFirst(t *testing.T) {
	oldMax := uploadTwinRegistryMax
	uploadTwinRegistryMax = 4
	defer func() { uploadTwinRegistryMax = oldMax }()
	now := time.Now()
	uploadTwinRegistry.Lock()
	for i := 0; i < 6; i++ {
		age := time.Duration(6-i) * time.Second
		if i < 3 {
			age += uploadTwinTombstoneTTL // expired
		}
		uploadTwinRegistry.byKey[uploadTwinKey{"round33", fmt.Sprint(i)}] =
			&uploadTwinEntry{count: 0, releasedAt: now.Add(-age)}
	}
	pruneUploadTwinRegistryLocked(now)
	_, oldestKept := uploadTwinRegistry.byKey[uploadTwinKey{"round33", "0"}]
	_, newestKept := uploadTwinRegistry.byKey[uploadTwinKey{"round33", "5"}]
	n := 0
	for key := range uploadTwinRegistry.byKey {
		if key.parent == "round33" {
			n++
			delete(uploadTwinRegistry.byKey, key)
		}
	}
	uploadTwinRegistry.Unlock()
	if oldestKept {
		t.Fatal("expired tombstone kept")
	}
	if !newestKept {
		t.Fatal("young tombstone evicted")
	}
	if n != 3 {
		t.Fatalf("round33 tombstones = %d, want 3 young kept", n)
	}
}

// Round 33 low: If-Range (no validator issued) ignores Range
// with a full 200; invalid Range likewise.
func TestRound33DownloadIfRangeAndInvalidRangeIgnored(t *testing.T) {
	cfg := testConfig(t)
	fake := &round10FakeDrive{}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", newRound10FakeDrive(t, fake))
	drive.ClearFindCache()
	defer drive.ClearFindCache()
	handler := Download(cfg, pool)
	for _, tc := range []struct{ name, rangeHdr, ifRange string }{
		{"if-range", "bytes=0-1", `"some-etag"`},
		{"invalid", "bytes=foo", ""},
	} {
		req := downloadReq("target1", "")
		req.Header.Set("Range", tc.rangeHdr)
		if tc.ifRange != "" {
			req.Header.Set("If-Range", tc.ifRange)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
			t.Fatalf("%s: got %d %q, want 200 full body", tc.name, rec.Code, rec.Body.String())
		}
	}
	// Overflow end clamps to a satisfiable 206.
	req := downloadReq("target1", "")
	req.Header.Set("Range", "bytes=0-99999999999999999999999")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusPartialContent || rec.Body.String() != "hello" {
		t.Fatalf("overflow range: got %d %q, want 206 hello", rec.Code, rec.Body.String())
	}
}
