package drive

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// Generation counters: a store computed before a clear/delete/invalidate
// must not resurrect stale cache state afterwards — for every cache.
func TestCacheGenerationsDropStaleStores(t *testing.T) {
	p := guardTestPool(t)

	ancGen := p.ancestryGeneration()
	p.AncestryDelete("file1")
	p.ancestrySetGen("a@example.com", "file1", true, ancGen, "abc")
	if _, ok := p.ancestryGet("a@example.com", "file1", "abc"); ok {
		t.Fatal("stale ancestry store after delete must be dropped")
	}
	p.ancestrySetGen("a@example.com", "file1", true, p.ancestryGeneration(), "abc")
	if v, ok := p.ancestryGet("a@example.com", "file1", "abc"); !ok || !v {
		t.Fatal("current-generation ancestry store must land")
	}

	metaGen := p.metaGeneration()
	p.MetaDelete("file1")
	p.metaSetGen("a@example.com", "file1", []string{"abc"}, metaGen)
	if _, ok := p.metaGet("a@example.com", "file1"); ok {
		t.Fatal("stale meta store after delete must be dropped")
	}

	nodeGen := nodeMetaGeneration(p)
	nodeMetaDelete(p, "file1")
	nodeMetaSetGen(p, "a@example.com", "file1", nodeMeta{parents: []string{"abc"}}, nodeGen)
	if _, ok := nodeMetaGet(p, "a@example.com", "file1"); ok {
		t.Fatal("stale nodeMeta store after delete must be dropped")
	}

	quotaGen := p.quotaGenerationFor("a@example.com")
	p.InvalidateQuota("a@example.com")
	p.storeQuotaGen("a@example.com", AccountQuota{Email: "a@example.com", Free: 100}, quotaGen)
	p.quotaMu.Lock()
	_, ok := p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if ok {
		t.Fatal("stale quota store after invalidate must be dropped")
	}

	// ClearCaches bumps every generation at once.
	ancGen, metaGen, nodeGen, quotaGen = p.ancestryGeneration(), p.metaGeneration(), nodeMetaGeneration(p), p.quotaGenerationFor("a@example.com")
	p.ClearCaches()
	p.ancestrySetGen("a@example.com", "f", true, ancGen, "abc")
	p.metaSetGen("a@example.com", "f", []string{"abc"}, metaGen)
	nodeMetaSetGen(p, "a@example.com", "f", nodeMeta{}, nodeGen)
	p.storeQuotaGen("a@example.com", AccountQuota{Free: 1}, quotaGen)
	if _, ok := p.ancestryGet("a@example.com", "f", "abc"); ok {
		t.Fatal("ancestry store across ClearCaches must be dropped")
	}
	if _, ok := p.metaGet("a@example.com", "f"); ok {
		t.Fatal("meta store across ClearCaches must be dropped")
	}
	if _, ok := nodeMetaGet(p, "a@example.com", "f"); ok {
		t.Fatal("nodeMeta store across ClearCaches must be dropped")
	}
	p.quotaMu.Lock()
	_, ok = p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if ok {
		t.Fatal("quota store across ClearCaches must be dropped")
	}
}

// Health whitewash guard: reconnect_required is sticky against later
// ok/error marks (e.g. a slow quota probe racing the revocation).
func TestHealthReconnectSticky(t *testing.T) {
	p := &Pool{health: map[string]accountHealth{}, quota: map[string]quotaEntry{}}
	p.markHealth("a@example.com", HealthReconnectRequired, "dead grant")
	p.markHealth("a@example.com", HealthOK, "")
	if status, _ := p.AccountHealth("a@example.com"); status != HealthReconnectRequired {
		t.Fatalf("ok mark whitewashed reconnect_required: %s", status)
	}
	p.markHealth("a@example.com", HealthError, "probe failed")
	if status, _ := p.AccountHealth("a@example.com"); status != HealthReconnectRequired {
		t.Fatalf("error mark downgraded reconnect_required: %s", status)
	}
	p.ClearHealth("a@example.com")
	p.markHealth("a@example.com", HealthOK, "")
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Fatalf("after ClearHealth health = %s, want ok", status)
	}
}

// Refresh-token rotation is compare-and-swap: a stale source cannot
// overwrite a newer grant stored by a reconnect, and a removed account
// is not resurrected.
func TestPersistRotatedRefreshTokenCAS(t *testing.T) {
	p, _ := ownPool(t)
	seed := func(refresh string) {
		t.Helper()
		if err := p.MutateTokens(func(data map[string]TokenRecord) error {
			data["a@example.com"] = TokenRecord{RefreshToken: refresh}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	stored := func() string {
		t.Helper()
		tokens, err := p.ReadTokensErr()
		if err != nil {
			t.Fatal(err)
		}
		return tokens["a@example.com"].RefreshToken
	}

	seed("refresh-old")
	applied, err := p.persistRotatedRefreshToken("a@example.com", "refresh-old", "refresh-rotated")
	if err != nil || !applied || stored() != "refresh-rotated" {
		t.Fatalf("CAS apply: applied=%v err=%v stored=%q", applied, err, stored())
	}
	// Reconnect stores a newer grant; the stale source rotates again
	// against its old expectation and must not overwrite it.
	seed("refresh-reconnected")
	applied, err = p.persistRotatedRefreshToken("a@example.com", "refresh-rotated", "refresh-stale")
	if err != nil || applied || stored() != "refresh-reconnected" {
		t.Fatalf("CAS stale overwrite: applied=%v err=%v stored=%q", applied, err, stored())
	}
	// Removed account: no resurrection.
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		delete(data, "a@example.com")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	applied, err = p.persistRotatedRefreshToken("a@example.com", "refresh-reconnected", "refresh-x")
	if err != nil || applied {
		t.Fatalf("removed account: applied=%v err=%v", applied, err)
	}
	if tokens, _ := p.ReadTokensErr(); len(tokens) != 0 {
		t.Fatal("removed account was resurrected")
	}
}

// Quota adjustment after a successful upload, and stale-probe protection.
func TestAdjustQuotaAfterUpload(t *testing.T) {
	p := reservationTestPool(100, time.Now().Add(time.Minute))
	p.quotaMu.Lock()
	e := p.quota["a@example.com"]
	e.val.Usage = 900
	p.quota["a@example.com"] = e
	p.quotaMu.Unlock()

	genBefore := p.quotaGenerationFor("a@example.com")
	p.AdjustQuotaAfterUpload("a@example.com", 30)
	p.quotaMu.Lock()
	hit := p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if hit.val.Free != 70 || hit.val.Usage != 930 {
		t.Fatalf("adjusted quota free=%d usage=%d, want 70/930", hit.val.Free, hit.val.Usage)
	}
	// A probe that started before the upload cannot overwrite the adjustment.
	p.storeQuotaGen("a@example.com", AccountQuota{Email: "a@example.com", Free: 100}, genBefore)
	p.quotaMu.Lock()
	hit = p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if hit.val.Free != 70 {
		t.Fatalf("stale probe overwrote adjustment: free=%d", hit.val.Free)
	}
	// Over-adjustment (cache already stale) invalidates instead of going negative.
	p.AdjustQuotaAfterUpload("a@example.com", 1000)
	p.quotaMu.Lock()
	_, ok := p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if ok {
		t.Fatal("over-adjustment must invalidate the cache entry")
	}
}

// Reservation pin/ensure: pinned reservations are never idle-swept (Drive
// leg), Ensure re-reserves after a sweep and extends a live reservation
// without a fresh quota probe, and a released reservation stays dead.
func TestUploadReservationPinAndEnsure(t *testing.T) {
	ctx := context.Background()
	p := reservationTestPool(100, time.Now().Add(time.Hour))
	r := p.NewUploadReservation("a@example.com")
	if !r.Grow(ctx, 50) {
		t.Fatal("grow should fit")
	}
	unpin := r.Pin()
	r.mu.Lock()
	r.last = time.Now().Add(-time.Hour)
	r.mu.Unlock()
	p.SweepExpiredReservations()
	if got := p.reserved["a@example.com"]; got != 50 {
		t.Fatalf("pinned reservation swept: reserved=%d, want 50", got)
	}
	unpin()
	r.mu.Lock()
	r.last = time.Now().Add(-time.Hour)
	r.mu.Unlock()
	p.SweepExpiredReservations()
	if got := p.reserved["a@example.com"]; got != 0 {
		t.Fatalf("unpinned idle reservation not swept: reserved=%d", got)
	}
	// Ensure before the Drive leg re-reserves the full amount.
	if !r.Ensure(ctx) {
		t.Fatal("Ensure after sweep should re-reserve")
	}
	if got := p.reserved["a@example.com"]; got != 50 {
		t.Fatalf("after Ensure reserved=%d, want 50", got)
	}
	// Ensure on a live reservation does not need a fresh quota probe:
	// expire the cache and remove any client, it still extends.
	p.quotaMu.Lock()
	e := p.quota["a@example.com"]
	e.expires = time.Now().Add(-time.Minute)
	p.quota["a@example.com"] = e
	p.quotaMu.Unlock()
	if !r.Ensure(ctx) {
		t.Fatal("Ensure on live reservation must not require fresh quota")
	}
	r.Release()
	if r.Grow(ctx, 1) || r.Ensure(ctx) {
		t.Fatal("released reservation must not be resurrected by Grow/Ensure")
	}
}

// fakeAboutSvc serves about.get slowly (until ctx cancel or delay).
func fakeAboutSvc(t *testing.T, delay time.Duration) *gdrive.Service {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"storageQuota": map[string]interface{}{"limit": "1000", "usage": "100"},
		})
	}))
	t.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// StorageStatus: caller cancellation returns promptly (nil) while the
// shared round continues; per-account timeout bounds a hung account.
func TestStorageStatusCancelAndPerAccountTimeout(t *testing.T) {
	oldProbe, oldRound := quotaProbeTimeout, storageStatusRoundTimeout
	quotaProbeTimeout = 300 * time.Millisecond
	storageStatusRoundTimeout = 5 * time.Second
	defer func() { quotaProbeTimeout, storageStatusRoundTimeout = oldProbe, oldRound }()

	p := guardTestPool(t)
	p.clients = map[string]*gdrive.Service{"a@example.com": fakeAboutSvc(t, 10*time.Second)}
	p.emails = []string{"a@example.com"}
	p.oauthSet = map[string]bool{}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	if got := p.StorageStatus(ctx); got != nil {
		t.Fatalf("cancelled caller got %v, want nil", got)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("cancelled StorageStatus took %s, want prompt return", elapsed)
	}
	// The shared round continues detached and finishes via the
	// per-account timeout; a later caller joins it / gets the result.
	start = time.Now()
	got := p.StorageStatus(context.Background())
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("StorageStatus round took %s, per-account timeout not applied", elapsed)
	}
	if len(got) != 1 || got[0].Health != HealthError {
		t.Fatalf("hung account row = %+v, want one error row", got)
	}
}

// Pool scan early exit: a primary hit returns without waiting for a
// hung secondary account.
func TestScanPoolEarlyExit(t *testing.T) {
	p := guardTestPool(t)
	fast := fakeDriveSvc(t)
	// fakeDriveSvc knows file1; make the slow account hang on files.get.
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(10 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()
	slow, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(slowSrv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	p.clients = map[string]*gdrive.Service{
		"a@example.com": fast,
		"b@example.com": slow,
	}
	p.emails = []string{"a@example.com", "b@example.com"}

	start := time.Now()
	found := p.FindFile(context.Background(), "file1")
	if found == nil || found.Email != "a@example.com" {
		t.Fatalf("found = %+v, want a@example.com hit", found)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("FindFile took %s, early exit not working", elapsed)
	}
	ClearFindCache()
}

// Ancestry memo soundness: an uncertain deep-path result for a shared
// node must not poison the shallow path to the same node.
func TestAncestryMemoUncertainNotPoisoning(t *testing.T) {
	nodes := map[string][]string{
		"abc": {},
		"S":   {"abc"},
		"T":   {"L1", "S"},
	}
	for i := 1; i <= 23; i++ {
		next := fmt.Sprintf("L%d", i+1)
		if i == 23 {
			next = "S"
		}
		nodes[fmt.Sprintf("L%d", i)] = []string{next}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		parents, ok := nodes[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"parents": parents, "trashed": false, "mimeType": FolderMimeType,
		})
	}))
	defer srv.Close()
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	p := guardTestPool(t)
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "T", p.CaptureHealthStamp("a@example.com")); !v.Allowed {
		t.Fatalf("T verdict = %+v, want allowed via shallow S path", v)
	}
}

// Descendant walk fails closed past the depth cap instead of answering
// "not a descendant".
func TestIsDescendantOrSelfDepthFailClosed(t *testing.T) {
	nodes := map[string][]string{}
	for i := 0; i < 40; i++ {
		nodes[fmt.Sprintf("n%d", i)] = []string{fmt.Sprintf("n%d", i+1)}
	}
	nodes["n40"] = []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		parents, ok := nodes[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"parents": parents, "trashed": false, "mimeType": FolderMimeType,
		})
	}))
	defer srv.Close()
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	p := guardTestPool(t)
	// n39 is an ancestor of n0 but beyond the depth cap: unknown -> error.
	if ok, err := p.IsDescendantOrSelf(context.Background(), svc, "n39", "n0", p.CaptureHealthStamp("a@example.com")); err == nil || ok {
		t.Fatalf("deep descendant: ok=%v err=%v, want fail-closed error", ok, err)
	}
	// Within the cap it still answers precisely.
	if ok, err := p.IsDescendantOrSelf(context.Background(), svc, "n5", "n0", p.CaptureHealthStamp("a@example.com")); err != nil || !ok {
		t.Fatalf("shallow descendant: ok=%v err=%v, want true", ok, err)
	}
}
