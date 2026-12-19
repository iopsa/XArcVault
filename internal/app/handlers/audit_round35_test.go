package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xarcvault/internal/app/drive"
)

// Round 35 H1: a child hidden in a SUBFOLDER (invisible to
// the top owner and the subfolder owner, visible only to a
// third pooled account) must abort the delete with nothing
// removed -- previously only the top folder's direct
// children were cross-checked through all accounts, so the
// subfolder deleted around the hidden child and claimed
// success, orphaning it.
func TestRound35HiddenChildSubfolder(t *testing.T) {
	cfg := testConfig(t)
	gone := map[string]bool{}
	treeA := map[string][]map[string]interface{}{
		"fold1": {child("sub1", drive.FolderMimeType, "a@example.com")},
		"sub1":  {child("fileA", "text/plain", "a@example.com")},
	}
	treeC := map[string][]map[string]interface{}{
		"sub1": {child("fileHidden", "text/plain", "c@example.com")},
	}
	fakeA := &fakeDeleteDrive{children: treeA, gone: gone}
	fakeC := &fakeDeleteDrive{children: treeC, gone: gone}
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
	if len(fakeA.deleted)+len(fakeC.deleted) != 0 {
		t.Fatalf("items deleted despite hidden child (A=%v C=%v)",
			fakeA.deleted, fakeC.deleted)
	}
	// Partial counts sum to descendants + top (sub1, fileA,
	// fold1 = 3), round 35 low.
	var resp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	total := resp["deleted"].(float64) + resp["failed"].(float64) +
		resp["skipped"].(float64)
	if total != 3 {
		t.Fatalf("partial counts sum %v, want 3 (%s)", total, rec.Body.String())
	}
}

// Round 35 H2: an account answering 401 in the
// cross-check fails closed with ITS stamp and a health
// mark -- not treated as "cannot see", not stamped on the
// top owner. A per-file 403 cannot-see is ignored.
func TestRound35CrossCheckAuth401(t *testing.T) {
	cfg := testConfig(t)
	gone := map[string]bool{}
	treeA := map[string][]map[string]interface{}{
		"fold1": {child("fileA", "text/plain", "a@example.com")},
	}
	fakeA := &fakeDeleteDrive{children: treeA, gone: gone}
	fakeB := &fakeDeleteDrive{children: treeA, gone: gone,
		listStatus: http.StatusUnauthorized, listReason: "authError"}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", fakeA.service(t))
	pool.SetClient("b@example.com", fakeB.service(t))

	allowed := map[string]bool{"fold1": true, "fileA": true}
	_, err := crossCheckFoldersAllAccounts(context.Background(), pool,
		[]string{"fold1"}, allowed)
	if err == nil {
		t.Fatal("401 in cross-check did not fail closed")
	}
	var ee *enumError
	if !errors.As(err, &ee) || ee.stamp.Email != "b@example.com" {
		t.Fatalf("cross-check error stamp = %+v, want b@example.com", ee)
	}
	pool.HandleAuthError(ee.stamp, err)
	if status, _ := pool.AccountHealth("b@example.com"); status != drive.HealthError {
		t.Fatalf("b health = %q, want error", status)
	}
	if status, _ := pool.AccountHealth("a@example.com"); status == drive.HealthError {
		t.Fatal("top owner health marked for another account's 401")
	}

	// Per-file 403 (insufficientFilePermissions) is
	// cannot-see: cross-check stands on A's answer.
	fakeB.listStatus = http.StatusForbidden
	fakeB.listReason = "insufficientFilePermissions"
	outside, err := crossCheckFoldersAllAccounts(context.Background(), pool,
		[]string{"fold1"}, allowed)
	if err != nil || outside != "" {
		t.Fatalf("cannot-see 403: outside=%q err=%v, want clean", outside, err)
	}
}

// Round 35 H2 integration: a 401 account in top-level
// union enumeration aborts the delete, nothing removed,
// health marked.
func TestRound35EnumerationAuth401(t *testing.T) {
	cfg := testConfig(t)
	gone := map[string]bool{}
	treeA := map[string][]map[string]interface{}{
		"fold1": {child("fileA", "text/plain", "a@example.com")},
	}
	fakeA := &fakeDeleteDrive{children: treeA, gone: gone}
	fakeB := &fakeDeleteDrive{children: treeA, gone: gone,
		listStatus: http.StatusUnauthorized, listReason: "authError"}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	pool.SetClient("b@example.com", fakeB.service(t))

	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svcA))
	if rec.Code == http.StatusOK {
		t.Fatalf("delete claimed success with auth-dead account (%s)", rec.Body.String())
	}
	if len(fakeA.deleted) != 0 {
		t.Fatalf("deleted %v despite 401 account", fakeA.deleted)
	}
	if status, _ := pool.AccountHealth("b@example.com"); status != drive.HealthError {
		t.Fatalf("b health = %q, want error", status)
	}
}

// Round 35 medium: a top child invisible to the top owner
// is enumerated via its owner and deleted; a transient
// failure on the first attempt aborts cleanly and the
// retry succeeds.
func TestRound35HiddenTopChildRetry(t *testing.T) {
	oldBackoff := deleteRetryBackoff
	deleteRetryBackoff = time.Millisecond
	defer func() { deleteRetryBackoff = oldBackoff }()

	cfg := testConfig(t)
	gone := map[string]bool{}
	treeA := map[string][]map[string]interface{}{
		"fold1": {child("fileA", "text/plain", "a@example.com")},
	}
	treeB := map[string][]map[string]interface{}{
		"fold1": {
			child("fileA", "text/plain", "a@example.com"),
			child("fileHidden", "text/plain", "b@example.com"),
		},
	}
	fakeA := &fakeDeleteDrive{children: treeA, gone: gone}
	fakeB := &fakeDeleteDrive{children: treeB, gone: gone}
	fakeB.listFailFirst.Store(3) // exhaust enumeration retries once
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	pool.SetClient("b@example.com", fakeB.service(t))

	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svcA))
	if rec.Code == http.StatusOK {
		t.Fatalf("first attempt claimed success (%s)", rec.Body.String())
	}
	if len(fakeA.deleted)+len(fakeB.deleted) != 0 {
		t.Fatalf("first attempt deleted items (A=%v B=%v)", fakeA.deleted, fakeB.deleted)
	}

	rec = httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svcA))
	if rec.Code != http.StatusOK {
		t.Fatalf("retry got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	deleted := map[string]bool{}
	for _, id := range append(fakeA.deleted, fakeB.deleted...) {
		deleted[id] = true
	}
	for _, id := range []string{"fileA", "fileHidden", "fold1"} {
		if !deleted[id] {
			t.Fatalf("%s not deleted on retry (A=%v B=%v)", id, fakeA.deleted, fakeB.deleted)
		}
	}
}

// Round 35 H3: scheduler move-out window + scenario math
// at 250ms/call, 32 workers, 12 pooled accounts.
// Batch verification cost for F folders is
// ceil((F+1)/20) list calls per union service.
func TestRound35SchedulerMoveOutWindow(t *testing.T) {
	if deleteReverifyItemTrigger != 256 {
		t.Fatalf("item trigger %d, want 256", deleteReverifyItemTrigger)
	}
	if deleteReverifyMaxInterval != 20*time.Second {
		t.Fatalf("max interval %v, want 20s", deleteReverifyMaxInterval)
	}
	// Cost gate: 256 items inside one reverify-cost of
	// elapsed time does not fire (reverify <= ~50% wall);
	// after the cost elapses it does.
	now := time.Now()
	sch := &deleteReverifyScheduler{lastVerify: now, lastCost: 8 * time.Second,
		itemsSince: deleteReverifyItemTrigger}
	if sch.due(now.Add(time.Second)) {
		t.Fatal("item trigger fired inside cost gate")
	}
	if !sch.due(now.Add(8 * time.Second)) {
		t.Fatal("item trigger did not fire after cost elapsed")
	}
	// Batch verify cost is small: 1000 folders -> 51 calls
	// -> ~0.4s at 250ms/32 workers, interval stays at the
	// 2s floor and the item trigger bounds the window to
	// 256 + one 128 sub-batch in flight.
	sch2 := &deleteReverifyScheduler{lastVerify: now}
	sch2.record(400*time.Millisecond, now)
	if sch2.interval() != deleteReverifyInterval {
		t.Fatalf("batch-cost interval %v, want floor %v",
			sch2.interval(), deleteReverifyInterval)
	}

	scenarios := []struct{ folders, files int }{
		{1000, 9000}, {5000, 5000}, {10000, 0},
	}
	const accounts = 12
	for _, sc := range scenarios {
		verifyCalls := (sc.folders + 1 + enumChunkFolders - 1) / enumChunkFolders * 2
		crossCalls := (sc.folders + 1 + crossCheckChunkFolders - 1) /
			crossCheckChunkFolders * accounts
		enumCalls := (sc.folders+enumChunkFolders-1)/enumChunkFolders*2 + accounts
		deleteCalls := sc.files*2 + sc.folders*3
		reverifyRounds := sc.files/deleteReverifyItemTrigger + 1
		calls := enumCalls + verifyCalls + crossCalls + deleteCalls +
			reverifyRounds*verifyCalls
		est := time.Duration(calls) * 250 * time.Millisecond /
			time.Duration(deleteParallelism)
		deadline := deletePhaseDeadline(sc.files, sc.folders, accounts)
		if est >= deadline {
			t.Fatalf("scenario %d folders/%d files: est %v >= deadline %v (calls %d)",
				sc.folders, sc.files, est, deadline, calls)
		}
		if deadline > 25*time.Minute {
			t.Fatalf("deadline %v exceeds 25m cap", deadline)
		}
		t.Logf("scenario %d folders/%d files: %d calls, est %v, deadline %v",
			sc.folders, sc.files, calls, est, deadline)
	}
}

// Round 35 medium: peek idle timer resets on every Read
// with bytes -- a slow drip outlasting one idle window
// completes; a genuine stall cancels.
func TestRound35PeekIdleReset(t *testing.T) {
	drip := &dripReader{chunks: 6, delay: 30 * time.Millisecond}
	buf := make([]byte, 64)
	cancelled := false
	n, err := peekDownloadBody(drip, buf, 6, 50*time.Millisecond,
		func() { cancelled = true })
	if err != nil && err != io.EOF {
		t.Fatalf("drip peek err %v", err)
	}
	if n != 6 || cancelled {
		t.Fatalf("drip peek n=%d cancelled=%v, want 6/false", n, cancelled)
	}

	ctx, cancel := context.WithCancel(context.Background())
	stall := &stallReader{ctx: ctx}
	start := time.Now()
	_, err = peekDownloadBody(stall, buf, 10, 40*time.Millisecond, cancel)
	if err == nil {
		t.Fatal("stall peek returned no error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("stall peek did not cancel promptly")
	}
}

type dripReader struct {
	chunks int
	delay  time.Duration
	sent   int
}

func (d *dripReader) Read(p []byte) (int, error) {
	if d.sent >= d.chunks {
		return 0, io.EOF
	}
	time.Sleep(d.delay)
	d.sent++
	p[0] = 'x'
	return 1, nil
}

type stallReader struct{ ctx context.Context }

func (s *stallReader) Read(p []byte) (int, error) {
	<-s.ctx.Done()
	return 0, s.ctx.Err()
}

// Round 35 low: identity;q=0 with no acceptable compressed
// variant is 406; woff2 is never outer-compressed.
func TestRound35StaticIdentityRefused(t *testing.T) {
	dir := t.TempDir()
	jsPath := filepath.Join(dir, "app.js")
	if err := os.WriteFile(jsPath,
		[]byte(strings.Repeat("function panel(){return 42;}\n", 4000)), 0o644); err != nil {
		t.Fatal(err)
	}
	serve := func(path, acceptEncoding string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/"+filepath.Base(path), nil)
		if acceptEncoding != "" {
			req.Header.Set("Accept-Encoding", acceptEncoding)
		}
		rec := httptest.NewRecorder()
		serveStaticFile(rec, req, path, "public, max-age=3600")
		return rec
	}
	if rec := serve(jsPath, "identity;q=0"); rec.Code != http.StatusNotAcceptable {
		t.Fatalf("identity;q=0: code %d, want 406", rec.Code)
	}
	if rec := serve(jsPath, "*;q=0"); rec.Code != http.StatusNotAcceptable {
		t.Fatalf("*;q=0: code %d, want 406", rec.Code)
	}
	if rec := serve(jsPath, "identity;q=0, br"); rec.Code != 200 ||
		rec.Header().Get("Content-Encoding") != "br" {
		t.Fatalf("identity;q=0,br: code %d enc %q, want 200 br",
			rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if rec := serve(jsPath, "identity;q=0, *;q=0.5"); rec.Code != 200 {
		t.Fatalf("identity;q=0,*;q=0.5: code %d, want 200", rec.Code)
	}

	fontPath := filepath.Join(dir, "ubuntu-400.woff2")
	if err := os.WriteFile(fontPath,
		[]byte(strings.Repeat("wOF2fontdata", 4000)), 0o644); err != nil {
		t.Fatal(err)
	}
	if compressibleStaticExt(fontPath) {
		t.Fatal("woff2 still compressible")
	}
	if rec := serve(fontPath, "br, gzip"); rec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("woff2 served with Content-Encoding %q",
			rec.Header().Get("Content-Encoding"))
	}
	if rec := serve(fontPath, "identity;q=0, br"); rec.Code != http.StatusNotAcceptable {
		t.Fatalf("woff2 identity;q=0: code %d, want 406", rec.Code)
	}
}

// Round 35 low: disk headroom applies to reserveInitial,
// and the grow promise is exact (no 8MiB phantom counting
// against other uploads).
func TestRound35DiskHeadroomAndExactPromise(t *testing.T) {
	orig := diskFreeBytesFn
	defer func() { diskFreeBytesFn = orig }()
	// 100 MiB free: headroom = min(512MiB, 5%) = 5 MiB.
	diskFreeBytesFn = func(string) (int64, error) { return 100 << 20, nil }
	dir := t.TempDir()

	a := newDiskStagingReservation(dir)
	defer a.release()
	if err := a.reserveInitial(96 << 20); !errors.Is(err, errDiskFull) {
		t.Fatalf("reserveInitial into headroom err = %v, want errDiskFull", err)
	}
	if err := a.reserveInitial(95 << 20); err != nil {
		t.Fatalf("reserveInitial at headroom edge: %v", err)
	}
	a.release()

	// Exact promise: b grows to 1MiB (checkedTo rounds to
	// 8MiB for statfs throttling); c must see only 1MiB
	// unwritten, not the 8MiB phantom.
	diskFreeBytesFn = func(string) (int64, error) { return 20 << 20, nil }
	b := newDiskStagingReservation(dir)
	defer b.release()
	if err := b.grow(1 << 20); err != nil {
		t.Fatalf("grow 1MiB: %v", err)
	}
	diskStagingMu.Lock()
	promised, checkedTo := b.promised, b.checkedTo
	diskStagingMu.Unlock()
	if promised != 1<<20 || checkedTo != 8<<20 {
		t.Fatalf("promised=%d checkedTo=%d, want 1MiB/8MiB", promised, checkedTo)
	}
	c := newDiskStagingReservation(dir)
	defer c.release()
	// 20MiB free, headroom 1MiB, b unwritten 1MiB: an
	// 18MiB declared promise fits exactly; with the old
	// phantom 8MiB it was refused.
	if err := c.reserveInitial(18 << 20); err != nil {
		t.Fatalf("reserveInitial behind exact promise: %v", err)
	}
}
