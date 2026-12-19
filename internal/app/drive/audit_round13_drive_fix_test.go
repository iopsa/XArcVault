package drive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// round13Svc serves files.get parents for nodes; ids in fail
// answer 500. hits counts fetches per id.
func round13Svc(t *testing.T, nodes map[string][]string, fail map[string]bool, hits map[string]int) *gdrive.Service {
	t.Helper()
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		mu.Lock()
		if hits != nil {
			hits[id]++
		}
		mu.Unlock()
		if fail[id] {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": 500, "message": "boom"},
			})
			return
		}
		parents, ok := nodes[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"parents": parents, "trashed": false, "mimeType": FolderMimeType,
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

// M4: the descendant walk stops at the archive root — an
// ancestor above the root is not proof, and nodes at/above
// the root are never fetched.
func TestRound13DescendantStopsAtArchiveRoot(t *testing.T) {
	hits := map[string]int{}
	svc := round13Svc(t, map[string][]string{
		"file1":   {"folder1"},
		"folder1": {"abc"}, // abc is the archive root (guardTestPool cfg)
		"abc":     {"above"},
		"above":   {"registeredAbove"},
	}, nil, hits)
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	ctx := context.Background()

	ok, err := p.IsDescendantOfAnyFresh(ctx, svc, []string{"registeredAbove"}, "file1", stamp)
	if ok || err != nil {
		t.Fatalf("ancestor above root: ok=%v err=%v, want false/nil", ok, err)
	}
	if hits["abc"] != 0 || hits["above"] != 0 {
		t.Fatalf("walk fetched at/above root: hits=%v", hits)
	}
	// The root itself and a folder below it still prove.
	if ok, err := p.IsDescendantOfAnyFresh(ctx, svc, []string{"abc"}, "file1", stamp); !ok || err != nil {
		t.Fatalf("root ancestor: ok=%v err=%v, want true/nil", ok, err)
	}
	if ok, err := p.IsDescendantOfAnyFresh(ctx, svc, []string{"folder1"}, "file1", stamp); !ok || err != nil {
		t.Fatalf("folder ancestor: ok=%v err=%v, want true/nil", ok, err)
	}
	// The root itself is not a descendant of a folder below it.
	if ok, err := p.IsDescendantOfAnyFresh(ctx, svc, []string{"folder1"}, "abc", stamp); ok || err != nil {
		t.Fatalf("root under folder: ok=%v err=%v, want false/nil", ok, err)
	}
}

// M4: one branch's Drive error does not abort the walk — a
// proof via another parent still blocks; without a proof the
// unresolved branch fails closed with the error.
func TestRound13DescendantContinuesOtherBranchesOnError(t *testing.T) {
	svc := round13Svc(t, map[string][]string{
		// Stack order pops "bad" first.
		"file1":      {"good", "bad"},
		"good":       {"registered"},
		"registered": {"abc"},
		"file2":      {"plain", "bad"},
		"plain":      {"abc"},
	}, map[string]bool{"bad": true}, nil)
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	ctx := context.Background()

	ok, err := p.IsDescendantOfAnyFresh(ctx, svc, []string{"registered"}, "file1", stamp)
	if !ok || err != nil {
		t.Fatalf("proof beside failed branch: ok=%v err=%v, want true/nil", ok, err)
	}
	ok, err = p.IsDescendantOfAnyFresh(ctx, svc, []string{"registered"}, "file2", stamp)
	if ok || err == nil {
		t.Fatalf("no proof + failed branch: ok=%v err=%v, want false/error", ok, err)
	}
}

// M4: an ancestor exactly one level above the depth cap is
// proof, not errAncestryTooDeep; a deeper one still fails
// closed, and a chain ending at the cap resolves cleanly.
func TestRound13DescendantAncestorAboveDepthCap(t *testing.T) {
	nodes := map[string][]string{}
	for i := 0; i <= ancestryMaxDepth; i++ {
		nodes[fmt.Sprintf("n%d", i)] = []string{fmt.Sprintf("n%d", i+1)}
	}
	nodes[fmt.Sprintf("n%d", ancestryMaxDepth+1)] = []string{fmt.Sprintf("n%d", ancestryMaxDepth+2)}
	svc := round13Svc(t, nodes, nil, nil)
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	ctx := context.Background()

	aboveCap := fmt.Sprintf("n%d", ancestryMaxDepth+1)
	if ok, err := p.IsDescendantOrSelfFresh(ctx, svc, aboveCap, "n0", stamp); !ok || err != nil {
		t.Fatalf("ancestor above cap: ok=%v err=%v, want true/nil", ok, err)
	}
	deeper := fmt.Sprintf("n%d", ancestryMaxDepth+2)
	if ok, err := p.IsDescendantOrSelfFresh(ctx, svc, deeper, "n0", stamp); ok || !errors.Is(err, errAncestryTooDeep) {
		t.Fatalf("ancestor beyond cap+1: ok=%v err=%v, want errAncestryTooDeep", ok, err)
	}
	// Chain that ends exactly at the cap: proven negative.
	nodes2 := map[string][]string{}
	for i := 0; i < ancestryMaxDepth; i++ {
		nodes2[fmt.Sprintf("m%d", i)] = []string{fmt.Sprintf("m%d", i+1)}
	}
	nodes2[fmt.Sprintf("m%d", ancestryMaxDepth)] = []string{}
	svc2 := round13Svc(t, nodes2, nil, nil)
	if ok, err := p.IsDescendantOrSelfFresh(ctx, svc2, "registered", "m0", stamp); ok || err != nil {
		t.Fatalf("chain ending at cap: ok=%v err=%v, want false/nil", ok, err)
	}
}

// M4: a direct ancestor anywhere in an over-budget parents
// list still proves; without it the truncated list is
// unresolved, never a proven negative.
func TestRound13DescendantHugeParents(t *testing.T) {
	old := ancestryMaxNodes
	ancestryMaxNodes = 4
	defer func() { ancestryMaxNodes = old }()

	parents := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "registered"}
	nodes := map[string][]string{"file1": parents, "registered": {"abc"}}
	for _, id := range parents[:9] {
		nodes[id] = []string{"abc"}
	}
	svc := round13Svc(t, nodes, nil, nil)
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")

	if ok, err := p.IsDescendantOfAnyFresh(context.Background(), svc, []string{"registered"}, "file1", stamp); !ok || err != nil {
		t.Fatalf("direct ancestor in huge parents: ok=%v err=%v, want true/nil", ok, err)
	}
	// Ancestor only reachable past the explored prefix.
	nodes["file1"] = []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "good"}
	nodes["good"] = []string{"registered"}
	svc2 := round13Svc(t, nodes, nil, nil)
	if ok, err := p.IsDescendantOfAnyFresh(context.Background(), svc2, []string{"registered"}, "file1", stamp); ok || !errors.Is(err, errAncestryTooLarge) {
		t.Fatalf("proof past parents prefix: ok=%v err=%v, want errAncestryTooLarge", ok, err)
	}
}

// M8: trimCacheMap evicts to 3/4 of max even when the expired
// scan alone brought the map back under the cap, so the next
// stores do not re-scan the whole map.
func TestRound13TrimCacheMapHeadroom(t *testing.T) {
	const max = 100
	now := time.Now()
	m := make(map[int]ancestryEntry, max+1)
	for i := 0; i < max; i++ {
		m[i] = ancestryEntry{expires: now.Add(time.Hour)}
	}
	m[0] = ancestryEntry{expires: now.Add(-time.Hour)} // one expired
	m[max] = ancestryEntry{expires: now.Add(time.Hour)}
	trimCacheMap(m, max, func(e ancestryEntry, trimNow time.Time) bool { return trimNow.After(e.expires) })
	if len(m) > max*3/4 {
		t.Fatalf("len after trim = %d, want <= %d (headroom)", len(m), max*3/4)
	}
	if _, ok := m[0]; ok {
		t.Fatal("expired entry survived trim")
	}
	// Headroom: max/4 further stores stay at/under the cap
	// without another eviction round.
	for i := 0; i < max/4; i++ {
		m[1000+i] = ancestryEntry{expires: now.Add(time.Hour)}
		trimCacheMap(m, max, func(e ancestryEntry, trimNow time.Time) bool { return trimNow.After(e.expires) })
	}
	if len(m) != max {
		t.Fatalf("len after headroom stores = %d, want %d (no re-trim)", len(m), max)
	}
}

// M9: aged tombstones prune opportunistically on read paths
// (throttled), young ones never do, and capacity shrinks.
func TestRound13TombstoneReadPruneAndShrink(t *testing.T) {
	p := guardTestPool(t)
	now := time.Now()
	aged := now.Add(-tombstoneMinLifetime - time.Minute)
	p.ancestryMu.Lock()
	p.ancestryDeletes.byID = map[string]tombstoneMark{
		"old1": {seq: 1, at: aged},
		"old2": {seq: 2, at: aged},
	}
	p.ancestryDeletes.queue = []tombstoneQueueEntry[string]{
		{id: "old1", seq: 1, at: aged},
		{id: "old2", seq: 2, at: aged},
	}
	p.ancestryDeletes.counter = 2
	p.ancestryDeletes.lastPrune = now // throttle: not due yet
	p.ancestryMu.Unlock()

	if _, ok := p.ancestryGet("a@example.com", "file1", "abc"); ok {
		t.Fatal("unexpected ancestry hit")
	}
	p.ancestryMu.Lock()
	if len(p.ancestryDeletes.byID) != 2 {
		t.Fatal("throttled read prune ran early")
	}
	p.ancestryDeletes.lastPrune = now.Add(-2 * tombstonePruneInterval)
	p.ancestryMu.Unlock()

	if _, ok := p.ancestryGet("a@example.com", "file1", "abc"); ok {
		t.Fatal("unexpected ancestry hit")
	}
	p.ancestryMu.Lock()
	if p.ancestryDeletes.byID != nil || p.ancestryDeletes.queue != nil {
		t.Fatalf("aged tombstones not pruned/released on read: byID=%v queue=%v",
			p.ancestryDeletes.byID, p.ancestryDeletes.queue)
	}
	p.ancestryMu.Unlock()

	// Young marks survive a due read prune.
	p.MetaDelete("young")
	p.metaMu.Lock()
	p.metaDeletes.lastPrune = time.Now().Add(-2 * tombstonePruneInterval)
	p.metaMu.Unlock()
	if _, ok := p.metaGet("a@example.com", "file1"); ok {
		t.Fatal("unexpected meta hit")
	}
	p.metaMu.Lock()
	_, youngKept := p.metaDeletes.byID["young"]
	p.metaMu.Unlock()
	if !youngKept {
		t.Fatal("young tombstone pruned on read path")
	}

	// Capacity shrink: mass expiry releases queue/map backing.
	var ts deleteTombstones[string]
	for i := 0; i < 5000; i++ {
		id := fmt.Sprintf("old%d", i)
		ts.counter++
		if ts.byID == nil {
			ts.byID = map[string]tombstoneMark{}
		}
		ts.byID[id] = tombstoneMark{seq: ts.counter, at: aged}
		ts.queue = append(ts.queue, tombstoneQueueEntry[string]{id: id, seq: ts.counter, at: aged})
	}
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("young%d", i)
		ts.counter++
		ts.byID[id] = tombstoneMark{seq: ts.counter, at: now}
		ts.queue = append(ts.queue, tombstoneQueueEntry[string]{id: id, seq: ts.counter, at: now})
	}
	ts.pruneLocked(now)
	if len(ts.byID) != 10 || len(ts.queue) != 10 {
		t.Fatalf("after prune byID=%d queue=%d, want 10/10", len(ts.byID), len(ts.queue))
	}
	if cap(ts.queue) > 64 {
		t.Fatalf("queue capacity not shrunk: cap=%d", cap(ts.queue))
	}
}

// Low: memoized certain verdicts answer before depth/budget
// checks; parents past the bound still surface the root proof.
func TestRound13WithinRootMemoOrderAndParentsBound(t *testing.T) {
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	memo := map[string]withinResult{
		"deep": {allowed: true, certain: true, proof: proofWith("deep")},
	}
	res := p.withinRootInner(context.Background(), nil, "deep", stamp, "abc",
		ancestryMaxDepth+5, map[string]bool{"deep": true}, memo, false,
		p.ancestryGeneration(), false, &ancestryBudget{remaining: 0})
	if !res.allowed || !res.certain {
		t.Fatalf("memoized verdict at depth/budget limit = %+v, want allowed/certain", res)
	}

	old := ancestryMaxNodes
	ancestryMaxNodes = 4
	defer func() { ancestryMaxNodes = old }()
	nodes := map[string][]string{
		"file1": {"a", "b", "c", "d", "abc"}, // root last, past the bound
		"a":     {}, "b": {}, "c": {}, "d": {}, "abc": {},
	}
	svc := round13Svc(t, nodes, nil, nil)
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", stamp); !v.Allowed {
		t.Fatalf("root parent past parents bound: verdict=%+v, want allowed", v)
	}
}

// Low: opportunistic reservation sweep is throttled when many
// reservations are live and scoped to its own pool; the
// explicit sweep always reclaims.
func TestRound13ReservationSweepThrottleAndScope(t *testing.T) {
	p := reservationTestPool(1<<40, time.Now().Add(time.Hour))
	other := reservationTestPool(1<<40, time.Now().Add(time.Hour))
	var all []*UploadReservation
	defer func() {
		for _, r := range all {
			r.Release()
		}
	}()
	idle := p.NewUploadReservation("a@example.com")
	all = append(all, idle)
	if !idle.Grow(context.Background(), 50) {
		t.Fatal("grow failed")
	}
	for i := 0; i < reservationSweepSmall+8; i++ {
		all = append(all, p.NewUploadReservation("a@example.com"))
	}
	otherIdle := other.NewUploadReservation("a@example.com")
	all = append(all, otherIdle)
	if !otherIdle.Grow(context.Background(), 70) {
		t.Fatal("other grow failed")
	}
	for _, r := range []*UploadReservation{idle, otherIdle} {
		r.mu.Lock()
		r.last = time.Now().Add(-time.Hour)
		r.mu.Unlock()
	}
	// Throttle window fresh: a Grow must not scan/reclaim.
	reservationRegistry.Lock()
	reservationRegistry.lastSweep[p] = time.Now()
	reservationRegistry.Unlock()
	if !all[1].Grow(context.Background(), 0) {
		t.Fatal("grow failed")
	}
	if got := p.reserved["a@example.com"]; got != 50 {
		t.Fatalf("throttled sweep reclaimed early: reserved=%d, want 50", got)
	}
	// Explicit sweep reclaims this pool only.
	p.SweepExpiredReservations()
	if got := p.reserved["a@example.com"]; got != 0 {
		t.Fatalf("explicit sweep: reserved=%d, want 0", got)
	}
	if got := other.reserved["a@example.com"]; got != 70 {
		t.Fatalf("sweep crossed pools: other reserved=%d, want 70", got)
	}
	other.SweepExpiredReservations()
	if got := other.reserved["a@example.com"]; got != 0 {
		t.Fatalf("other explicit sweep: reserved=%d, want 0", got)
	}
}

// Low: a quota backoff row from before ClearCaches is never
// served after it, and a pre-clear probe cannot write one.
func TestRound13QuotaBackoffNotServedAfterClearCaches(t *testing.T) {
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	p.ClearCaches() // cacheEpoch now > 0
	p.quotaMu.Lock()
	if p.quotaBackoff == nil {
		p.quotaBackoff = map[string]quotaBackoffEntry{}
	}
	p.quotaBackoff["a@example.com"] = quotaBackoffEntry{
		val:   AccountQuota{Email: "a@example.com", Free: -1, Health: HealthError},
		until: time.Now().Add(time.Hour), epoch: stamp.epoch, gen: stamp.gen,
		cacheEpoch: 0, // pre-clear
	}
	p.quotaMu.Unlock()
	if _, ok := p.quotaCached(stamp); ok {
		t.Fatal("pre-clear backoff served by quotaCached")
	}
	// quotaFor must probe instead of serving it.
	var calls atomic.Int64
	svc := round7AboutSvc(t, 0, &calls)
	q := p.quotaFor(context.Background(), stamp, svc)
	if q.Free < 0 {
		t.Fatalf("quotaFor served pre-clear backoff: %+v", q)
	}
	p.quotaMu.Lock()
	_, hasBackoff := p.quotaBackoff["a@example.com"]
	p.quotaMu.Unlock()
	if hasBackoff {
		t.Fatal("pre-clear backoff row not dropped")
	}

	// Write side: a probe whose generation predates the clear
	// (epoch stale, everything else current) cannot record a
	// backoff after it.
	p2 := guardTestPool(t)
	stamp2 := p2.CaptureHealthStamp("a@example.com")
	p2.ClearCaches()
	gen := p2.quotaGenerationFor("a@example.com")
	gen.epoch-- // registered before the clear
	call := &quotaCall{done: make(chan struct{})}
	seq := p2.beginQuotaProbe("a@example.com")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]interface{}{"code": 401, "message": "token has been revoked"},
		})
	}))
	t.Cleanup(srv.Close)
	revokedSvc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	p2.runQuotaProbe(context.Background(), quotaCallKey{email: "a@example.com"}, call, stamp2, revokedSvc, gen, seq)
	p2.quotaMu.Lock()
	_, hasBackoff = p2.quotaBackoff["a@example.com"]
	p2.quotaMu.Unlock()
	if hasBackoff {
		t.Fatal("pre-clear probe wrote a backoff after ClearCaches")
	}
}

// Low: healthGen growth prunes past account scale (with the
// epoch bump that keeps it safe); nodeMeta clear generation
// lives on the pool.
func TestRound13HealthGenPruneAndNodeMetaGen(t *testing.T) {
	p := guardTestPool(t)
	p.mu.Lock()
	p.emails = []string{"a@example.com"}
	p.clients = map[string]*gdrive.Service{"a@example.com": {}}
	p.mu.Unlock()
	oldStamp := p.CaptureHealthStamp("a@example.com")
	p.healthMu.Lock()
	if p.healthGen == nil {
		p.healthGen = map[string]uint64{}
	}
	for i := 0; i < quotaProbeSeqMax+10; i++ {
		p.healthGen[fmt.Sprintf("gone%d@example.com", i)] = 1
	}
	p.healthMu.Unlock()

	p.ClearHealth("a@example.com")
	p.healthMu.Lock()
	remaining := len(p.healthGen)
	_, pooledKept := p.healthGen["a@example.com"]
	p.healthMu.Unlock()
	if remaining != 1 || !pooledKept {
		t.Fatalf("healthGen after prune = %d entries (pooled kept=%v), want 1/true", remaining, pooledKept)
	}
	if p.stampCurrent(oldStamp) {
		t.Fatal("pre-prune stamp still current after epoch-bump prune")
	}

	before := nodeMetaGeneration(p)
	nodeMetaClearPool(p)
	after := nodeMetaGeneration(p)
	if after.clear != before.clear+1 || p.nodeMetaClearGen != after.clear {
		t.Fatalf("nodeMeta clear gen before=%d after=%d pool=%d", before.clear, after.clear, p.nodeMetaClearGen)
	}
}

// Low: ReloadThrottled with an already-cancelled caller does
// not spawn a load or burn cooldown state.
func TestRound13ReloadThrottledCancelledCaller(t *testing.T) {
	p := guardTestPool(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p.ReloadThrottled(ctx) {
		t.Fatal("cancelled ReloadThrottled reported success")
	}
	time.Sleep(50 * time.Millisecond)
	p.refreshMu.Lock()
	lastFail, lastRefresh := p.lastRefreshFail, p.lastRefresh
	p.refreshMu.Unlock()
	if !lastFail.IsZero() || !lastRefresh.IsZero() {
		t.Fatalf("cancelled caller burned cooldown: lastFail=%v lastRefresh=%v", lastFail, lastRefresh)
	}
}

// Low: quotaBackoffClearGen values are never reissued after
// eviction/reset (ABA), and ReserveUpload ignores expired
// quota rows.
func TestRound13BackoffClearGenABAAndReserveExpired(t *testing.T) {
	p := guardTestPool(t)
	p.quotaMu.Lock()
	p.bumpBackoffClearGenLocked("a@example.com")
	v1 := p.quotaBackoffClearGen["a@example.com"]
	delete(p.quotaBackoffClearGen, "a@example.com") // simulate trim eviction
	p.bumpBackoffClearGenLocked("a@example.com")
	v2 := p.quotaBackoffClearGen["a@example.com"]
	p.quotaMu.Unlock()
	if v2 <= v1 {
		t.Fatalf("clear gen reissued after eviction: v1=%d v2=%d", v1, v2)
	}
	p.ClearCaches()
	p.quotaMu.Lock()
	p.bumpBackoffClearGenLocked("a@example.com")
	v3 := p.quotaBackoffClearGen["a@example.com"]
	p.quotaMu.Unlock()
	if v3 <= v2 {
		t.Fatalf("clear gen reissued after ClearCaches reset: v2=%d v3=%d", v2, v3)
	}

	p2 := reservationTestPool(0, time.Now().Add(-time.Hour)) // expired, Free 0
	if !p2.ReserveUpload("a@example.com", 60) {
		t.Fatal("expired quota row blocked ReserveUpload")
	}
	p2.ReleaseUpload("a@example.com", 60)
	p3 := reservationTestPool(0, time.Now().Add(time.Hour)) // fresh, Free 0
	if p3.ReserveUpload("a@example.com", 60) {
		t.Fatal("fresh full quota row did not block ReserveUpload")
	}
}

// Proof chains: multi-parent union traversal, overflow cap,
// and delete invalidation through a shared subtree.
func TestRound13ProofChain(t *testing.T) {
	shared := proofWith("shared", proofWith("root"))
	proof := proofWith("file", proofWith("left", shared), proofWith("right", shared))
	if proof.overflow {
		t.Fatal("small proof overflowed")
	}
	var ts deleteTombstones[string]
	ts.mark("root")
	if !anyProofDeletedAfter(&ts, proof, 0) {
		t.Fatal("delete of shared proof node not detected")
	}
	if anyProofDeletedAfter(&ts, proof, ts.counter) {
		t.Fatal("delete before snapshot reported")
	}
	sets := make([]proofSet, 0, proofMaxNodes+1)
	for i := 0; i <= proofMaxNodes; i++ {
		sets = append(sets, proofWith(fmt.Sprintf("n%d", i)))
	}
	if big := proofWith("file", sets...); !big.overflow {
		t.Fatal("oversized proof did not overflow")
	}
	if got := dedupeStrings([]string{"a", "b", "a", "c", "b"}); strings.Join(got, ",") != "a,b,c" {
		t.Fatalf("dedupeStrings = %v", got)
	}
	if !isTokenRevoked(errString("oauth2: INVALID_GRANT")) ||
		!isTokenRevoked(errString("Token Has Been Revoked")) ||
		isTokenRevoked(errString("googleapi: Error 404: not found")) {
		t.Fatal("isTokenRevoked fold classification wrong")
	}
}
