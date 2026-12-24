package handlers

import (
	"bytes"
	"context"
	"errors"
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
	"google.golang.org/api/googleapi"
)

// Round 36 H1 (mandatory): a batch cross-check chunk
// refused whole because ONE parent is cannot-see for an
// account must fall back per-folder for that account --
// a hidden child under a sibling parent in the same
// chunk must still be found.
func TestRound36CrossCheckBatchCannotSeeFallback(t *testing.T) {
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
			"p1": {child("hidden", "text/plain", "b@example.com")},
		},
		gone:             gone,
		cannotSeeParents: map[string]bool{"p0": true},
	}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", fakeA.service(t))
	pool.SetClient("b@example.com", fakeB.service(t))

	outside, err := crossCheckFoldersAllAccounts(context.Background(), pool, folderIDs, allowed)
	if err != nil {
		t.Fatalf("cross-check err %v, want nil", err)
	}
	if outside != "hidden" {
		t.Fatalf("outside = %q, want hidden (batch cannot-see masked sibling parent)", outside)
	}
}

// Round 36 H2 (mandatory): a hidden child added into a
// subfolder DURING the file phase (after the pre-delete
// cross-check passed) must keep the subfolder and top:
// the cross-check repeats before the folder phase.
func TestRound36ConcurrentAddHiddenChild(t *testing.T) {
	cfg := testConfig(t)
	gone := map[string]bool{}
	treeA := map[string][]map[string]interface{}{
		"fold1": {child("sub1", drive.FolderMimeType, "a@example.com")},
		"sub1":  {child("fileA", "text/plain", "a@example.com")},
	}
	treeC := map[string][]map[string]interface{}{"sub1": {}}
	fakeA := &fakeDeleteDrive{children: treeA, gone: gone}
	fakeC := &fakeDeleteDrive{children: treeC, gone: gone}
	fakeA.deleteHook = func(id string) {
		if id != "fileA" {
			return
		}
		fakeC.mu.Lock()
		fakeC.children["sub1"] = append(fakeC.children["sub1"],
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
	for _, id := range fakeA.deleted {
		if id == "sub1" || id == "fold1" {
			t.Fatalf("folder %s deleted around concurrent hidden child (deleted %v)", id, fakeA.deleted)
		}
	}
	foundFile := false
	for _, id := range fakeA.deleted {
		if id == "fileA" {
			foundFile = true
		}
	}
	if !foundFile {
		t.Fatalf("fileA not deleted before folder phase (deleted %v)", fakeA.deleted)
	}
	if len(fakeC.deleted) != 0 {
		t.Fatalf("c deleted %v, want none", fakeC.deleted)
	}
}

// Round 36 H3 (mandatory): 403 quotaExceeded in the
// cross-check fails closed with that account's stamp and
// a health mark -- never cannot-see, never retried.
func TestRound36CrossCheckQuota403(t *testing.T) {
	cfg := testConfig(t)
	gone := map[string]bool{}
	treeA := map[string][]map[string]interface{}{
		"fold1": {child("fileA", "text/plain", "a@example.com")},
	}
	fakeA := &fakeDeleteDrive{children: treeA, gone: gone}
	fakeB := &fakeDeleteDrive{children: treeA, gone: gone,
		listStatus: http.StatusForbidden, listReason: "quotaExceeded"}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", fakeA.service(t))
	pool.SetClient("b@example.com", fakeB.service(t))

	allowed := map[string]bool{"fold1": true, "fileA": true}
	outside, err := crossCheckFoldersAllAccounts(context.Background(), pool,
		[]string{"fold1"}, allowed)
	if err == nil {
		t.Fatal("quotaExceeded in cross-check did not fail closed")
	}
	if outside != "" {
		t.Fatalf("outside = %q, want empty", outside)
	}
	var ee *enumError
	if !errors.As(err, &ee) || ee.stamp.Email != "b@example.com" {
		t.Fatalf("cross-check error stamp = %+v, want b@example.com", ee)
	}
	if fakeB.listCalls.Load() != 1 {
		t.Fatalf("quota 403 listed %d times, want 1 (no blind retry)", fakeB.listCalls.Load())
	}
	handleDeleteDriveError(pool, ee.stamp, err)
	if status, _ := pool.AccountHealth("b@example.com"); status != drive.HealthError {
		t.Fatalf("b health = %q, want error", status)
	}
	if status, _ := pool.AccountHealth("a@example.com"); status == drive.HealthError {
		t.Fatal("a health marked for b's quota error")
	}
}

// Round 36 H3 classification table: narrow cannot-see
// whitelist; quota/daily/sharing reasons are neither
// cannot-see nor transient.
func TestRound36CannotSeeWhitelist(t *testing.T) {
	mk := func(code int, reasons ...string) error {
		gerr := &googleapi.Error{Code: code}
		for _, r := range reasons {
			gerr.Errors = append(gerr.Errors, googleapi.ErrorItem{Reason: r})
		}
		return gerr
	}
	cases := []struct {
		err       error
		cannotSee bool
		transient bool
	}{
		{mk(404), true, false},
		{mk(404, "notFound"), true, false},
		{mk(403), true, false},
		{mk(403, "insufficientFilePermissions"), true, false},
		{mk(403, "appNotAuthorizedToFile"), true, false},
		{mk(403, "teamDriveMembershipRequired"), true, false},
		{mk(403, "quotaExceeded"), false, false},
		{mk(403, "dailyLimitExceeded"), false, false},
		{mk(403, "storageQuotaExceeded"), false, false},
		{mk(403, "sharingRateLimitExceeded"), false, false},
		{mk(403, "insufficientPermissions"), false, false},
		{mk(403, "rateLimitExceeded"), false, true},
		{mk(403, "userRateLimitExceeded"), false, true},
		{mk(400, "invalid"), false, false},
	}
	for i, c := range cases {
		if got := isCannotSeeDriveError(c.err); got != c.cannotSee {
			t.Errorf("case %d: cannotSee=%v want %v (%v)", i, got, c.cannotSee, c.err)
		}
		if got := isTransientDriveError(c.err); got != c.transient {
			t.Errorf("case %d: transient=%v want %v (%v)", i, got, c.transient, c.err)
		}
	}
}

// Round 36 H3 integration: a quota-limited account in
// top-level union enumeration aborts the delete, nothing
// removed, health marked on that account.
func TestRound36EnumerationQuota403(t *testing.T) {
	cfg := testConfig(t)
	gone := map[string]bool{}
	treeA := map[string][]map[string]interface{}{
		"fold1": {child("fileA", "text/plain", "a@example.com")},
	}
	fakeA := &fakeDeleteDrive{children: treeA, gone: gone}
	fakeB := &fakeDeleteDrive{children: treeA, gone: gone,
		listStatus: http.StatusForbidden, listReason: "dailyLimitExceeded"}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	pool.SetClient("b@example.com", fakeB.service(t))

	req := httptest.NewRequest("DELETE", "/api/files/fold1", nil)
	rec := httptest.NewRecorder()
	deleteFolderTree(cfg, pool, rec, req, "fold1", round12Found(pool, svcA))
	if rec.Code == http.StatusOK {
		t.Fatalf("delete claimed success with quota-limited account (%s)", rec.Body.String())
	}
	if len(fakeA.deleted) != 0 {
		t.Fatalf("deleted %v despite quota-limited account", fakeA.deleted)
	}
	if status, _ := pool.AccountHealth("b@example.com"); status != drive.HealthError {
		t.Fatalf("b health = %q, want error", status)
	}
}

// Round 36 medium: verify fallback is per-chunk +
// targeted -- one cannot-see parent costs one targeted
// parent GET (for the unobserved folder), not one GET
// per folder.
func TestRound36VerifyTargetedFallback(t *testing.T) {
	cfg := testConfig(t)
	gone := map[string]bool{}
	tree := map[string][]map[string]interface{}{
		"fold1": {
			child("sub1", drive.FolderMimeType, "a@example.com"),
			child("sub2", drive.FolderMimeType, "a@example.com"),
		},
		"sub1":  {child("leaf1", drive.FolderMimeType, "a@example.com")},
		"sub2":  {},
		"leaf1": {},
	}
	fakeA := &fakeDeleteDrive{children: tree, gone: gone,
		cannotSeeParents: map[string]bool{"sub1": true}}
	pool := drive.NewPool(cfg)
	svcA := fakeA.service(t)
	pool.SetClient("a@example.com", svcA)
	stamp := pool.CaptureHealthStamp("a@example.com")
	folders := []deleteNode{
		{id: "sub1", parent: "fold1", owner: "a@example.com", isFolder: true},
		{id: "sub2", parent: "fold1", owner: "a@example.com", isFolder: true},
		{id: "leaf1", parent: "sub1", owner: "a@example.com", isFolder: true},
	}
	inTree, err := verifyFolderChains(context.Background(), pool, "fold1", folders,
		[]enumService{{svc: svcA, stamp: stamp}},
		func(deleteNode) (*gdrive.Service, drive.HealthStamp) { return svcA, stamp })
	if err != nil {
		t.Fatalf("verify err %v", err)
	}
	for _, id := range []string{"sub1", "sub2", "leaf1"} {
		if !inTree[id] {
			t.Fatalf("%s judged out of tree (%v)", id, inTree)
		}
	}
	if got := fakeA.getCalls.Load(); got != 1 {
		t.Fatalf("targeted parent GETs = %d, want 1 (leaf1 only)", got)
	}
}

// Round 36 medium: scheduler seeds from pre-verify
// completion (cross-check time counts), overall cap
// inside the panel wait, phase deadline capped.
func TestRound36SchedulerSeedAndDeadline(t *testing.T) {
	now := time.Now()
	sch := &deleteReverifyScheduler{lastVerify: now.Add(-10 * time.Second),
		lastCost: 400 * time.Millisecond}
	if !sch.due(now) {
		t.Fatal("reverify not due 10s after pre-verify completion")
	}
	if deleteOverallTimeout >= 30*time.Minute {
		t.Fatalf("overall timeout %v not inside panel 30m wait", deleteOverallTimeout)
	}
	if d := deletePhaseDeadline(0, 10000, 12); d > 25*time.Minute {
		t.Fatalf("phase deadline %v exceeds 25m cap", d)
	}
	if d := deletePhaseDeadline(9000, 1000, 12); d <= folderDeleteTimeout {
		t.Fatalf("large-tree phase deadline %v, want extension past %v", d, folderDeleteTimeout)
	}
}

// Round 36 medium: peek total cap cancels a stall the
// idle timer would allow; a body larger than the buffer
// stops peeking after the first bytes.
func TestRound36PeekTotalCapAndFirstByte(t *testing.T) {
	old := downloadPeekTotalTimeout
	downloadPeekTotalTimeout = 50 * time.Millisecond
	defer func() { downloadPeekTotalTimeout = old }()

	ctx, cancel := context.WithCancel(context.Background())
	stall := &stallReader{ctx: ctx}
	buf := make([]byte, 64)
	start := time.Now()
	_, err := peekDownloadBody(stall, buf, 10, 10*time.Second, cancel)
	if err == nil {
		t.Fatal("stall peek returned no error despite total cap")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("peek total cap did not cancel promptly")
	}

	downloadPeekTotalTimeout = old
	drip := &dripReader{chunks: 10, delay: time.Millisecond}
	n, err := peekDownloadBody(drip, buf, 1000, 5*time.Second, func() {})
	if err != nil {
		t.Fatalf("first-byte peek err %v", err)
	}
	if n != 1 {
		t.Fatalf("peek read %d bytes of a >buffer body, want 1 (first chunk)", n)
	}
}

// Round 36 low: 406 carries no immutable Cache-Control /
// plain ETag; a 304 never claims a variant that would
// 406 (identity refused + incompressible).
func TestRound36Static406And304Variant(t *testing.T) {
	dir := t.TempDir()
	jsPath := filepath.Join(dir, "app.js")
	if err := os.WriteFile(jsPath,
		[]byte(strings.Repeat("function panel(){return 42;}\n", 4000)), 0o644); err != nil {
		t.Fatal(err)
	}
	serve := func(path, acceptEncoding string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/"+filepath.Base(path), nil)
		if acceptEncoding != "" {
			req.Header.Set("Accept-Encoding", acceptEncoding)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		serveStaticFile(rec, req, path, "private, max-age=31536000, immutable")
		return rec
	}
	rec := serve(jsPath, "identity;q=0", nil)
	if rec.Code != http.StatusNotAcceptable {
		t.Fatalf("identity;q=0 code %d, want 406", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("406 Cache-Control %q, want no-store", cc)
	}
	if etag := rec.Header().Get("ETag"); etag != "" {
		t.Fatalf("406 ETag %q, want empty", etag)
	}

	// Incompressible .js: identity refused + br accepted
	// would 406, so INM/IMS must not 304.
	rndPath := filepath.Join(dir, "rnd.js")
	data := make([]byte, 8192)
	seed := uint32(12345)
	for i := range data {
		seed = seed*1664525 + 1013904223
		data[i] = byte(seed >> 24)
	}
	if err := os.WriteFile(rndPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	// Content-hash ETag: derive the br form from the
	// plain response's ETag.
	plainRec := serve(rndPath, "", nil)
	brETag := strings.TrimSuffix(plainRec.Header().Get("ETag"), `"`) + `-br"`
	rec = serve(rndPath, "identity;q=0, br", map[string]string{"If-None-Match": brETag})
	if rec.Code != http.StatusNotAcceptable {
		t.Fatalf("INM on 406 variant: code %d, want 406", rec.Code)
	}
	rec = serve(rndPath, "identity;q=0, br", map[string]string{
		"If-Modified-Since": time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)})
	if rec.Code != http.StatusNotAcceptable {
		t.Fatalf("IMS on 406 variant: code %d, want 406", rec.Code)
	}
}

// Round 36 low: a waiter whose leader aborted on the
// compression semaphore retries and gets the compressed
// bytes instead of plain/406.
func TestRound36StaticLeaderAbortWaiterRetry(t *testing.T) {
	dir := t.TempDir()
	jsPath := filepath.Join(dir, "app.js")
	if err := os.WriteFile(jsPath,
		[]byte(strings.Repeat("function panel(){return 42;}\n", 4000)), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(jsPath)
	if err != nil {
		t.Fatal(err)
	}
	// Fill the semaphore so the leader queues on it.
	compressSem <- struct{}{}
	compressSem <- struct{}{}
	released := false
	defer func() {
		if !released {
			<-compressSem
			<-compressSem
		}
	}()
	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		compressedStaticCtx(leaderCtx, jsPath, info, "br")
	}()
	time.Sleep(50 * time.Millisecond)
	type result struct {
		data []byte
		ok   bool
	}
	waiterDone := make(chan result, 1)
	go func() {
		data, ok := compressedStaticCtx(context.Background(), jsPath, info, "br")
		waiterDone <- result{data, ok}
	}()
	time.Sleep(50 * time.Millisecond)
	cancelLeader()
	<-leaderDone
	<-compressSem
	<-compressSem
	released = true
	select {
	case res := <-waiterDone:
		if !res.ok || len(res.data) == 0 {
			t.Fatal("waiter inherited leader abort instead of retrying")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("waiter never completed after leader abort")
	}
}

// Round 36 low: compression quality is deterministic --
// re-compressing after a cache eviction yields identical
// bytes under the same strong ETag.
func TestRound36StaticDeterministicQuality(t *testing.T) {
	dir := t.TempDir()
	jsPath := filepath.Join(dir, "app.js")
	if err := os.WriteFile(jsPath,
		[]byte(strings.Repeat("function panel(){return 42;}\n", 4000)), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(jsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, enc := range []string{"br", "gzip"} {
		first, ok := compressedStaticCtx(context.Background(), jsPath, info, enc)
		if !ok {
			t.Fatalf("%s compression failed", enc)
		}
		key := compressedCacheKeyFor(jsPath, info, enc)
		// Round 37 low: evict with full accounting --
		// deleting entries[key] directly left the
		// global cache bytes/order counting a phantom.
		gzipCache.evict(key)
		defer gzipCache.evict(key)
		second, ok := compressedStaticCtx(context.Background(), jsPath, info, enc)
		if !ok || !bytes.Equal(first, second) {
			t.Fatalf("%s bytes differ across recompression", enc)
		}
	}
}

// Round 36 medium/low: headroom comes from total size
// (preserved as avail shrinks), and a chunked upload's
// checkedTo span is spoken for against a later declared
// upload.
func TestRound36DiskHeadroomTotalAndCheckedPriority(t *testing.T) {
	orig := diskSpaceFn
	defer func() { diskSpaceFn = orig }()
	avail := int64(100 << 20)
	diskSpaceFn = func(string) (int64, int64, error) { return avail, 100 << 20, nil }
	dir := t.TempDir()

	a := newDiskStagingReservation(dir)
	if err := a.reserveInitial(95 << 20); err != nil {
		t.Fatalf("reserve at headroom edge: %v", err)
	}
	a.release()
	// Disk filled by others: avail 10MiB, headroom is
	// still 5MiB (5% of total), so 6MiB must refuse --
	// 5%-of-avail would have allowed it.
	avail = 10 << 20
	b := newDiskStagingReservation(dir)
	defer b.release()
	if err := b.reserveInitial(6 << 20); !errors.Is(err, errDiskFull) {
		t.Fatalf("reserve into preserved headroom err = %v, want errDiskFull", err)
	}
	b.release()

	avail = 20 << 20
	diskSpaceFn = func(string) (int64, int64, error) { return avail, 20 << 20, nil }
	chunked := newDiskStagingReservation(dir)
	defer chunked.release()
	if err := chunked.grow(1<<20 + 1); err != nil {
		t.Fatalf("chunked grow: %v", err)
	}
	declared := newDiskStagingReservation(dir)
	defer declared.release()
	// checkedTo = 2MiB spoken for, headroom 1MiB:
	// 18MiB declared does not fit, 17MiB fits exactly.
	if err := declared.reserveInitial(18 << 20); !errors.Is(err, errDiskFull) {
		t.Fatalf("declared over checkedTo err = %v, want errDiskFull", err)
	}
	if err := declared.reserveInitial(17 << 20); err != nil {
		t.Fatalf("declared at checkedTo edge: %v", err)
	}
}

// Round 36 low: internal sentinels are not retried as
// transient; cross-check reports outside + auth error
// together; in-gate walk ctx is deadline-bounded.
func TestRound36SentinelRetryAndOutsideAuth(t *testing.T) {
	attempts := 0
	err := retryTransientDriveOp(context.Background(), func() error {
		attempts++
		return errOutsideChild
	})
	if !errors.Is(err, errOutsideChild) || attempts != 1 {
		t.Fatalf("sentinel retried: attempts=%d err=%v", attempts, err)
	}

	cfg := testConfig(t)
	gone := map[string]bool{}
	treeA := map[string][]map[string]interface{}{
		"fold1": {child("hidden", "text/plain", "a@example.com")},
	}
	fakeA := &fakeDeleteDrive{children: treeA, gone: gone}
	fakeB := &fakeDeleteDrive{children: treeA, gone: gone,
		listStatus: http.StatusUnauthorized, listReason: "authError"}
	pool := drive.NewPool(cfg)
	pool.SetClient("a@example.com", fakeA.service(t))
	pool.SetClient("b@example.com", fakeB.service(t))
	outside, err := crossCheckFoldersAllAccounts(context.Background(), pool,
		[]string{"fold1"}, map[string]bool{"fold1": true})
	if outside != "hidden" {
		t.Fatalf("outside = %q, want hidden", outside)
	}
	var ee *enumError
	if !errors.As(err, &ee) || ee.stamp.Email != "b@example.com" {
		t.Fatalf("auth verdict lost beside outside child: err=%v", err)
	}

	old := mutationGateWalkTimeout
	mutationGateWalkTimeout = 50 * time.Millisecond
	defer func() { mutationGateWalkTimeout = old }()
	ctx, cancel := inGateWalkCtx(context.Background())
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > 60*time.Millisecond {
		t.Fatalf("in-gate walk ctx deadline %v ok=%v, want ~50ms", deadline, ok)
	}
}
