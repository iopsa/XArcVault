package drive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// H1: a cached certain-negative carries its proof chain; a
// tombstone on a proof node (folder moved into the archive)
// invalidates the derived negative immediately instead of
// answering stale for the rest of ancestryTTL.
func TestRound9AncestryProofChainInvalidation(t *testing.T) {
	p := guardTestPool(t)
	var mu sync.Mutex
	parents := map[string][]string{
		"abc":     {},
		"folder1": {"outside"},
		"outside": {},
		"file1":   {"folder1"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		mu.Lock()
		pars, ok := parents[id]
		mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"parents": pars, "trashed": false, "mimeType": FolderMimeType,
		})
	}))
	t.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	stamp := p.CaptureHealthStamp("a@example.com")
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", stamp); v.Allowed || v.Uncertain {
		t.Fatalf("verdict = %+v, want certain negative", v)
	}
	if allowed, ok := p.ancestryGet("a@example.com", "file1", "abc"); !ok || allowed {
		t.Fatalf("cached negative = %v,%v, want false,true", allowed, ok)
	}
	// Folder moved into the archive: only the folder is
	// tombstoned, yet the derived negative must drop.
	p.AncestryDelete("folder1")
	if _, ok := p.ancestryGet("a@example.com", "file1", "abc"); ok {
		t.Fatal("derived negative served after proof-node tombstone")
	}
	// End to end: move lands (meta tombstone as the move path
	// issues) and the next check walks to Allowed.
	mu.Lock()
	parents["folder1"] = []string{"abc"}
	mu.Unlock()
	p.MetaDelete("folder1")
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", stamp); !v.Allowed {
		t.Fatalf("verdict after move = %+v, want allowed", v)
	}
}

// H2: tombstone lifetime covers the longest cache TTL
// (ancestryTTL), pruning is oldest-first, and re-marking one
// id does not grow the prune queue (amortized mark).
func TestRound9TombstoneLifetimeAndAmortizedPrune(t *testing.T) {
	if tombstoneMinLifetime < ancestryTTL {
		t.Fatalf("tombstoneMinLifetime %s < ancestryTTL %s", tombstoneMinLifetime, ancestryTTL)
	}
	var ts deleteTombstones[string]
	now := time.Now()
	seed := func(id string, age time.Duration) {
		ts.counter++
		at := now.Add(-age)
		if ts.byID == nil {
			ts.byID = map[string]tombstoneMark{}
		}
		ts.byID[id] = tombstoneMark{seq: ts.counter, at: at}
		ts.queue = append(ts.queue, tombstoneQueueEntry[string]{id: id, seq: ts.counter, at: at})
	}
	seed("aged", tombstoneMinLifetime+time.Minute)
	seed("five-min", 5*time.Minute) // > old 2m lifetime, < ancestryTTL
	ts.mark("new")
	if ts.deletedAfter("aged", 0) {
		t.Fatal("aged tombstone not pruned oldest-first")
	}
	if !ts.deletedAfter("five-min", 0) {
		t.Fatal("5m tombstone pruned before ancestryTTL entry could expire")
	}
	if !ts.deletedAfter("new", 0) {
		t.Fatal("young tombstone pruned")
	}
	// Amortized: 1000 re-marks of one id leave a bounded queue.
	var ts2 deleteTombstones[string]
	for i := 0; i < 1000; i++ {
		ts2.mark("same")
	}
	if got := len(ts2.queue) - ts2.head; got > 2 {
		t.Fatalf("prune queue after 1000 re-marks = %d entries, want bounded", got)
	}
	if len(ts2.byID) != 1 {
		t.Fatalf("byID = %d entries, want 1", len(ts2.byID))
	}
}

// Proof sets cap to a conservative overflow instead of O(n^2)
// union copying on wide DAGs.
func TestRound9ProofSetOverflow(t *testing.T) {
	var sets []proofSet
	for i := 0; i < proofMaxNodes+10; i++ {
		sets = append(sets, proofWith(fmt.Sprintf("n%d", i)))
	}
	proof := proofWith("root-file", sets...)
	if !proof.overflow {
		t.Fatal("oversized proof did not overflow")
	}
	var ts deleteTombstones[string]
	snap := ts.counter
	if anyProofDeletedAfter(&ts, proof, snap) {
		t.Fatal("overflow proof matched with no delete since snapshot")
	}
	ts.mark("unrelated")
	if !anyProofDeletedAfter(&ts, proof, snap) {
		t.Fatal("overflow proof did not match a later delete")
	}
}

// round9AboutSvc blocks the first about.get until its request
// context ends, then answers fast; counts calls.
func round9AboutSvc(t *testing.T, calls *atomic.Int64) *gdrive.Service {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			select {
			case <-time.After(5 * time.Second):
			case <-r.Context().Done():
				return
			}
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

// H3: an upload adjustment cancelling the probe a waiter is
// joined to must not surface as a cancelled/full row: the
// waiter re-probes (pending deduction applied).
func TestRound9QuotaWaiterReprobesAfterAdjust(t *testing.T) {
	var calls atomic.Int64
	svc := round9AboutSvc(t, &calls)
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	done := make(chan AccountQuota, 1)
	go func() { done <- p.quotaFor(context.Background(), stamp, svc) }()
	time.Sleep(100 * time.Millisecond)
	p.AdjustQuotaAfterUpload("a@example.com", 10)
	select {
	case q := <-done:
		if q.Free != 890 {
			t.Fatalf("waiter row = %+v, want re-probed free=890 (900-10 pending)", q)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter did not re-probe after adjustment cancelled its probe")
	}
	if calls.Load() != 2 {
		t.Fatalf("probes = %d, want 2", calls.Load())
	}
}

// H3 boundary: the waiter's OWN cancellation still returns
// promptly with a cancelled row (no re-probe loop).
func TestRound9QuotaWaiterOwnCancel(t *testing.T) {
	var calls atomic.Int64
	svc := round9AboutSvc(t, &calls)
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan AccountQuota, 1)
	go func() { done <- p.quotaFor(ctx, stamp, svc) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case q := <-done:
		if q.Free >= 0 {
			t.Fatalf("cancelled waiter row = %+v, want error row", q)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter blocked past its own cancellation")
	}
	p.InvalidateQuota("a@example.com") // stop the detached probe
}

// M1: an explicit backoff clear racing a revoked probe's
// backoff write drops the write (atomic check+write); a
// stale-stamp caller cannot delete the fresh grant's backoff.
func TestRound9BackoffAtomicClearAndStaleStamp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]interface{}{"code": 401, "message": "token has been revoked"},
		})
	}))
	t.Cleanup(srv.Close)
	revoked, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	call := &quotaCall{done: make(chan struct{}), backoffClearGen: p.quotaBackoffClearGen["a@example.com"]}
	seq := p.beginQuotaProbe("a@example.com")
	gen := p.quotaGenerationFor("a@example.com")
	p.InvalidateQuota("a@example.com") // explicit clear after registration
	p.runQuotaProbe(context.Background(), quotaCallKey{email: "a@example.com"}, call, stamp, revoked, gen, seq)
	p.quotaMu.Lock()
	_, hasBackoff := p.quotaBackoff["a@example.com"]
	p.quotaMu.Unlock()
	if hasBackoff {
		t.Fatal("backoff write landed after explicit clear")
	}

	// Stale stamp must not delete the fresh grant's backoff.
	p2 := guardTestPool(t)
	oldStamp := p2.CaptureHealthStamp("a@example.com")
	p2.ClearHealth("a@example.com")
	newStamp := p2.CaptureHealthStamp("a@example.com")
	p2.quotaMu.Lock()
	if p2.quotaBackoff == nil {
		p2.quotaBackoff = map[string]quotaBackoffEntry{}
	}
	p2.quotaBackoff["a@example.com"] = quotaBackoffEntry{
		val:   AccountQuota{Email: "a@example.com", Free: -1, Health: HealthError},
		until: time.Now().Add(time.Minute), epoch: newStamp.epoch, gen: newStamp.gen,
	}
	p2.quotaMu.Unlock()
	var calls atomic.Int64
	fast := round7AboutSvc(t, 0, &calls)
	_ = p2.quotaFor(context.Background(), oldStamp, fast)
	p2.quotaMu.Lock()
	_, hasBackoff = p2.quotaBackoff["a@example.com"]
	p2.quotaMu.Unlock()
	if !hasBackoff {
		t.Fatal("stale-stamp quotaFor deleted fresh grant's backoff")
	}
}

// M2: a mid-scan ReadDir error is returned with the partial
// candidates and truncated=true (Load installs degraded, not
// clean); EOF is a clean complete scan.
func TestRound9ScanCredentialsMidScanError(t *testing.T) {
	batches := [][]credDirEntry{
		{{name: "b.json"}, {name: "a.json"}, {name: "notes.txt"}},
		{{name: "c.json"}},
	}
	i := 0
	names, truncated, err := scanCredentialsEntries(func() ([]credDirEntry, error) {
		if i >= len(batches) {
			return nil, errors.New("boom")
		}
		b := batches[i]
		i++
		if i == len(batches) {
			return b, errors.New("boom")
		}
		return b, nil
	})
	if err == nil || !truncated {
		t.Fatalf("scan err=%v truncated=%v, want error + truncated", err, truncated)
	}
	if strings.Join(names, ",") != "a.json,b.json,c.json" {
		t.Fatalf("partial names = %v, want a,b,c", names)
	}
	names, truncated, err = scanCredentialsEntries(func() ([]credDirEntry, error) {
		return []credDirEntry{{name: "a.json"}}, io.EOF
	})
	if err != nil || truncated || len(names) != 1 {
		t.Fatalf("EOF scan = %v truncated=%v err=%v, want clean", names, truncated, err)
	}
}

// M4: a stale-stamp revoked error must not invalidate the
// fresh grant's quota/backoff or mark its health.
func TestRound9HandleAuthErrorStaleStamp(t *testing.T) {
	p := guardTestPool(t)
	oldStamp := p.CaptureHealthStamp("a@example.com")
	p.ClearHealth("a@example.com") // reconnect
	newStamp := p.CaptureHealthStamp("a@example.com")
	p.quotaMu.Lock()
	p.quota["a@example.com"] = quotaEntry{
		val:     AccountQuota{Email: "a@example.com", Free: 900, Health: HealthOK},
		expires: time.Now().Add(time.Minute),
	}
	if p.quotaBackoff == nil {
		p.quotaBackoff = map[string]quotaBackoffEntry{}
	}
	p.quotaBackoff["a@example.com"] = quotaBackoffEntry{
		val: AccountQuota{Email: "a@example.com", Free: -1}, until: time.Now().Add(time.Minute),
		epoch: newStamp.epoch, gen: newStamp.gen,
	}
	p.quotaMu.Unlock()

	p.HandleAuthError(oldStamp, errors.New("invalid_grant"))
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Fatalf("health = %q, want ok (stale error marked fresh grant)", status)
	}
	p.quotaMu.Lock()
	_, hasQuota := p.quota["a@example.com"]
	_, hasBackoff := p.quotaBackoff["a@example.com"]
	p.quotaMu.Unlock()
	if !hasQuota || !hasBackoff {
		t.Fatalf("fresh grant cache wiped by stale error: quota=%v backoff=%v", hasQuota, hasBackoff)
	}
}

// M3: ClearHealth clears the account's non-quota caches, and
// a verdict returned under a stale stamp is Uncertain.
func TestRound9ClearHealthClearsCachesAndStaleVerdict(t *testing.T) {
	ClearFindCache()
	t.Cleanup(ClearFindCache)
	p := guardTestPool(t)
	p.ancestrySetGen("a@example.com", "file1", false, p.ancestryGeneration(), "abc")
	p.ancestrySetGen("b@example.com", "file1", false, p.ancestryGeneration(), "abc")
	p.metaSetGen("a@example.com", "file1", []string{"abc"}, p.metaGeneration())
	nodeMetaSetGen(p, "a@example.com", "file1", nodeMeta{parents: []string{"abc"}}, nodeMetaGeneration(p))
	findCacheStoreGen("file1", &Found{Email: "a@example.com"}, false, findCacheGeneration())
	findCacheStoreGen("missing1", nil, true, findCacheGeneration())

	staleStamp := p.CaptureHealthStamp("a@example.com")
	p.ClearHealth("a@example.com")

	if _, ok := p.ancestryGet("a@example.com", "file1", "abc"); ok {
		t.Fatal("ancestry entry survived ClearHealth")
	}
	if _, ok := p.ancestryGet("b@example.com", "file1", "abc"); !ok {
		t.Fatal("other account's ancestry entry cleared")
	}
	if _, ok := p.metaGet("a@example.com", "file1"); ok {
		t.Fatal("meta entry survived ClearHealth")
	}
	if _, ok := nodeMetaGet(p, "a@example.com", "file1"); ok {
		t.Fatal("node entry survived ClearHealth")
	}
	if _, cached := findCacheGet("file1"); cached {
		t.Fatal("find entry survived ClearHealth")
	}
	if _, cached := findCacheGet("missing1"); cached {
		t.Fatal("cached-missing survived ClearHealth")
	}
	svc := fakeDriveSvc(t)
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", staleStamp); !v.Uncertain || v.Allowed {
		t.Fatalf("stale-stamp verdict = %+v, want Uncertain", v)
	}
}

// M5: a healthy-but-blackholing primary no longer serializes
// FindFile behind lookupTimeout: the hedge starts the rest
// scan and its hit wins.
func TestRound9FindFilePrimaryHedge(t *testing.T) {
	ClearFindCache()
	t.Cleanup(ClearFindCache)
	old := findPrimaryHedgeDelay
	findPrimaryHedgeDelay = 100 * time.Millisecond
	defer func() { findPrimaryHedgeDelay = old }()

	p, _ := round6Pool(t, `,"primary_download_account":"a@example.com"`)
	var aCalls atomic.Int64
	aSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aCalls.Add(1)
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(aSrv.Close)
	aSvc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(aSrv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	p.SetClient("a@example.com", aSvc)
	p.SetClient("b@example.com", fakeDriveSvc(t))
	start := time.Now()
	found := p.FindFile(context.Background(), "file1")
	if found == nil || found.Email != "b@example.com" {
		t.Fatalf("found = %+v, want b@example.com via hedge", found)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("FindFile took %s behind blackhole primary", elapsed)
	}
	if aCalls.Load() != 1 {
		t.Fatalf("primary probed %d times, want 1", aCalls.Load())
	}
}

// M5 negative-cache rule under hedge: definitive 404 from
// every account (slow primary included) still negative-caches.
func TestRound9FindFileHedgeDefinitiveMissing(t *testing.T) {
	ClearFindCache()
	t.Cleanup(ClearFindCache)
	oldHedge, oldLookup := findPrimaryHedgeDelay, lookupTimeout
	findPrimaryHedgeDelay = 50 * time.Millisecond
	defer func() { findPrimaryHedgeDelay, lookupTimeout = oldHedge, oldLookup }()

	p, _ := round6Pool(t, `,"primary_download_account":"a@example.com"`)
	notFound := func(delay time.Duration, calls *atomic.Int64) *gdrive.Service {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": 404, "message": "not found"},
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
	var aCalls, bCalls atomic.Int64
	p.SetClient("a@example.com", notFound(300*time.Millisecond, &aCalls))
	p.SetClient("b@example.com", notFound(0, &bCalls))
	if found := p.FindFile(context.Background(), "file404"); found != nil {
		t.Fatalf("found = %+v, want nil", found)
	}
	if found := p.FindFile(context.Background(), "file404"); found != nil {
		t.Fatalf("cached found = %+v, want nil", found)
	}
	if aCalls.Load() != 1 || bCalls.Load() != 1 {
		t.Fatalf("probes a=%d b=%d, want 1/1 (second lookup negative-cached)", aCalls.Load(), bCalls.Load())
	}
}

// M6: fresh walks are semaphore-bounded with a ctx-aware
// queue: a queued caller cancelled while waiting spawns no
// walk and returns Uncertain promptly.
func TestRound9FreshWalkSemaphore(t *testing.T) {
	oldWalk, oldNode := freshWalkLimit, freshNodeLimit
	freshWalkLimit, freshNodeLimit = 1, 1
	defer func() { freshWalkLimit, freshNodeLimit = oldWalk, oldNode }()

	var counts sync.Map
	svc := round7SlowNodeSvc(t, 250*time.Millisecond, &counts)
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	done := make(chan ArchiveVerdict, 1)
	go func() { done <- p.CheckWithinArchiveRootFresh(context.Background(), svc, "file1", stamp) }()
	time.Sleep(50 * time.Millisecond) // first walk holds the only slot

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	v := p.CheckWithinArchiveRootFresh(ctx, svc, "file1", stamp)
	if !v.Uncertain {
		t.Fatalf("queued fresh verdict = %+v, want Uncertain on cancel", v)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("queued fresh check blocked %s past cancellation", elapsed)
	}
	if v := <-done; !v.Allowed {
		t.Fatalf("first fresh verdict = %+v, want allowed", v)
	}
	if n := round6Count(&counts, "file1"); n != 1 {
		t.Fatalf("file1 fetches = %d, want 1 (cancelled queued walk spawned nothing)", n)
	}

	// Fresh node fetches are bounded the same way.
	p2 := guardTestPool(t)
	stamp2 := p2.CaptureHealthStamp("a@example.com")
	nodeDone := make(chan error, 1)
	go func() {
		_, err := p2.NodeInfoFresh(context.Background(), svc, "file1", stamp2)
		nodeDone <- err
	}()
	time.Sleep(50 * time.Millisecond)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	if _, err := p2.NodeInfoFresh(ctx2, svc, "folder1", stamp2); err == nil {
		t.Fatal("queued fresh node fetch succeeded past cancellation")
	}
	if err := <-nodeDone; err != nil {
		t.Fatalf("first fresh node fetch err = %v", err)
	}
	if n := round6Count(&counts, "folder1"); n != 1 {
		t.Fatalf("folder1 fetches = %d, want 1 (only the walk's; queued node fetch spawned nothing)", n)
	}
}

// M8: StorageStatus rows carry Degraded (json:"-") while the
// installed snapshot is degraded; LoadStatus exposes the pair.
func TestRound9StorageStatusDegradedFlag(t *testing.T) {
	p, _ := round6Pool(t, "")
	p.SetClient("a@example.com", fakeDriveSvc(t))
	p.recordLoadOutcome(ErrPoolLoadDegraded, true)
	if st := p.LoadStatus(); !st.Degraded || !st.ReloadDirty || st.LastDegradedLoadAt.IsZero() {
		t.Fatalf("LoadStatus = %+v, want degraded+dirty with timestamp", st)
	}
	rows, stale := p.StorageStatusStale(context.Background())
	if len(rows) != 1 {
		t.Fatalf("rows = %+v, want 1", rows)
	}
	if !rows[0].Degraded {
		t.Fatalf("row = %+v, want Degraded=true", rows[0])
	}
	if stale || rows[0].Stale {
		t.Fatalf("stale=%v row.Stale=%v, want fresh round", stale, rows[0].Stale)
	}
}
