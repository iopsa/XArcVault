package drive

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

// fakeDriveSvc serves files.get metadata for a fixed node tree:
//
//	abc (root folder) ─ folder1 ─ file1
//	                  └ trashFolder (trashed) ─ file2
//	                  └ file3 (trashed)
func fakeDriveSvc(t *testing.T) *gdrive.Service {
	t.Helper()
	nodes := map[string]map[string]interface{}{
		"abc":         {"parents": []string{}, "trashed": false, "mimeType": FolderMimeType},
		"folder1":     {"parents": []string{"abc"}, "trashed": false, "mimeType": FolderMimeType},
		"file1":       {"parents": []string{"folder1"}, "trashed": false, "mimeType": "text/plain"},
		"trashFolder": {"parents": []string{"abc"}, "trashed": true, "mimeType": FolderMimeType},
		"file2":       {"parents": []string{"trashFolder"}, "trashed": false, "mimeType": "text/plain"},
		"file3":       {"parents": []string{"abc"}, "trashed": true, "mimeType": "text/plain"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		node, ok := nodes[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": 404, "message": "not found"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(node)
	}))
	t.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"),
		option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func guardTestPool(t *testing.T) *Pool {
	t.Helper()
	base, _ := testPool(t) // cfg root_folder_id = "abc"
	return &Pool{
		cfg:      base.cfg,
		ancestry: map[accountNodeKey]ancestryEntry{},
		meta:     map[accountNodeKey]metaEntry{},
		quota:    map[string]quotaEntry{},
		reserved: map[string]int64{},
		health:   map[string]accountHealth{},
	}
}

func TestTrashedGuards(t *testing.T) {
	p := guardTestPool(t)
	svc := fakeDriveSvc(t)
	ctx := context.Background()

	if v := p.CheckWithinArchiveRoot(ctx, svc, "file1", p.CaptureHealthStamp("a@example.com")); !v.Allowed || v.Trashed {
		t.Fatalf("file1 verdict = %+v, want allowed", v)
	}
	// Trashed ancestor blocks, and reports the trashed reason.
	if v := p.CheckWithinArchiveRoot(ctx, svc, "file2", p.CaptureHealthStamp("a@example.com")); v.Allowed || !v.Trashed {
		t.Fatalf("file2 verdict = %+v, want trashed rejection", v)
	}
	// Trashed file itself blocks.
	if v := p.CheckWithinArchiveRoot(ctx, svc, "file3", p.CaptureHealthStamp("a@example.com")); v.Allowed || !v.Trashed {
		t.Fatalf("file3 verdict = %+v, want trashed rejection", v)
	}
	// Restore path: membership still holds despite trash.
	if !p.IsWithinArchiveRootAllowTrashed(ctx, svc, "file2", p.CaptureHealthStamp("a@example.com")) {
		t.Fatal("restore check for file2 should allow trashed ancestor")
	}
	if !p.IsWithinArchiveRootAllowTrashed(ctx, svc, "file3", p.CaptureHealthStamp("a@example.com")) {
		t.Fatal("restore check for file3 should allow trashed file")
	}
	// Destination-folder mime check data.
	info, err := p.NodeInfo(ctx, svc, "folder1", p.CaptureHealthStamp("a@example.com"))
	if err != nil || !info.IsFolder || info.Trashed {
		t.Fatalf("folder1 info = %+v err=%v", info, err)
	}
	info, err = p.NodeInfo(ctx, svc, "file1", p.CaptureHealthStamp("a@example.com"))
	if err != nil || info.IsFolder {
		t.Fatalf("file1 info = %+v err=%v, want non-folder", info, err)
	}
}

func TestIsDescendantOrSelf(t *testing.T) {
	p := guardTestPool(t)
	svc := fakeDriveSvc(t)
	ctx := context.Background()

	if ok, err := p.IsDescendantOrSelf(ctx, svc, "folder1", "file1", p.CaptureHealthStamp("a@example.com")); err != nil || !ok {
		t.Fatalf("file1 under folder1: ok=%v err=%v", ok, err)
	}
	if ok, err := p.IsDescendantOrSelf(ctx, svc, "folder1", "folder1", p.CaptureHealthStamp("a@example.com")); err != nil || !ok {
		t.Fatalf("folder1 under itself: ok=%v err=%v", ok, err)
	}
	if ok, err := p.IsDescendantOrSelf(ctx, svc, "file1", "folder1", p.CaptureHealthStamp("a@example.com")); err != nil || ok {
		t.Fatalf("folder1 under file1: ok=%v err=%v, want false", ok, err)
	}
}

func TestDefinitiveNotFoundClassification(t *testing.T) {
	if !isDefinitiveNotFound(&googleapi.Error{Code: http.StatusNotFound}) {
		t.Fatal("404 must be definitive")
	}
	for _, code := range []int{401, 403, 429, 500, 503} {
		if isDefinitiveNotFound(&googleapi.Error{Code: code}) {
			t.Fatalf("%d must be transient, not definitive", code)
		}
	}
	if isDefinitiveNotFound(errors.New("connection reset")) {
		t.Fatal("network error must be transient")
	}
}

func TestFindCacheGeneration(t *testing.T) {
	ClearFindCache()
	defer ClearFindCache()
	gen := findCacheGeneration()
	// A clear racing the scan invalidates its store.
	ClearFindCache()
	findCacheStoreGen("fileX", &Found{Email: "a@example.com"}, false, gen)
	if _, cached := findCacheGet("fileX"); cached {
		t.Fatal("stale-generation store must be dropped")
	}
	// Current generation stores; delete removes and bumps generation.
	findCacheStoreGen("fileX", nil, true, findCacheGeneration())
	if hit, cached := findCacheGet("fileX"); !cached || hit != nil {
		t.Fatalf("negative entry: hit=%v cached=%v", hit, cached)
	}
	FindCacheDelete("fileX")
	if _, cached := findCacheGet("fileX"); cached {
		t.Fatal("deleted entry must not be served")
	}
}

func reservationTestPool(free int64, expires time.Time) *Pool {
	return &Pool{
		clients:  map[string]*gdrive.Service{},
		quota:    map[string]quotaEntry{"a@example.com": {val: AccountQuota{Email: "a@example.com", Free: free}, expires: expires}},
		reserved: map[string]int64{},
		health:   map[string]accountHealth{},
	}
}

func TestUploadReservationIncrementalStrict(t *testing.T) {
	ctx := context.Background()
	p := reservationTestPool(100, time.Now().Add(time.Minute))
	r := p.NewUploadReservation("a@example.com")
	if !r.Grow(ctx, 60) {
		t.Fatal("first grow should fit")
	}
	if r.Grow(ctx, 60) {
		t.Fatal("grow past free space should fail")
	}
	if !r.Grow(ctx, 40) {
		t.Fatal("grow to exactly free space should fit")
	}
	if got := p.reserved["a@example.com"]; got != 100 {
		t.Fatalf("reserved = %d, want 100", got)
	}
	r.Release()
	r.Release() // idempotent
	if got := p.reserved["a@example.com"]; got != 0 {
		t.Fatalf("reserved after release = %d, want 0", got)
	}
}

func TestUploadReservationNoSilentSuccessOnStaleQuota(t *testing.T) {
	ctx := context.Background()
	// Empty quota cache + no client to re-probe: fail closed.
	p := &Pool{
		clients:  map[string]*gdrive.Service{},
		quota:    map[string]quotaEntry{},
		reserved: map[string]int64{},
		health:   map[string]accountHealth{},
	}
	if p.NewUploadReservation("a@example.com").Grow(ctx, 10) {
		t.Fatal("grow with empty quota cache must not silently succeed")
	}
	// Expired quota cache + no client: fail closed.
	p2 := reservationTestPool(100, time.Now().Add(-time.Minute))
	if p2.NewUploadReservation("a@example.com").Grow(ctx, 10) {
		t.Fatal("grow with expired quota cache must not silently succeed")
	}
}

func TestUploadReservationIdleTTL(t *testing.T) {
	old := uploadReservationIdleTTL
	uploadReservationIdleTTL = time.Minute
	defer func() { uploadReservationIdleTTL = old }()

	ctx := context.Background()
	p := reservationTestPool(100, time.Now().Add(time.Hour))
	r := p.NewUploadReservation("a@example.com")
	if !r.Grow(ctx, 50) {
		t.Fatal("grow should fit")
	}
	// Simulate idleness past the TTL; the next sweep reclaims the bytes.
	r.mu.Lock()
	r.last = time.Now().Add(-2 * time.Minute)
	r.mu.Unlock()
	p.SweepExpiredReservations()
	if got := p.reserved["a@example.com"]; got != 0 {
		t.Fatalf("reserved after idle sweep = %d, want 0", got)
	}
	// Growing again re-reserves the full amount plus the delta.
	if !r.Grow(ctx, 10) {
		t.Fatal("grow after sweep should re-reserve")
	}
	if r.Bytes() != 60 || p.reserved["a@example.com"] != 60 {
		t.Fatalf("bytes=%d reserved=%d, want 60/60", r.Bytes(), p.reserved["a@example.com"])
	}
	r.Release()
}
