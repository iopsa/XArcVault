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

// Round10: non-fresh singleflight families are semaphore-bounded
// like fresh work. A queued distinct-key leader cancelled while
// waiting registers/spawns nothing and returns Uncertain
// promptly; a duplicate waiter joins without a slot.
func TestRound10SharedWalkSemaphore(t *testing.T) {
	oldWalk, oldNode := sharedWalkLimit, sharedNodeLimit
	sharedWalkLimit, sharedNodeLimit = 1, 1
	defer func() { sharedWalkLimit, sharedNodeLimit = oldWalk, oldNode }()

	var counts sync.Map
	svc := round7SlowNodeSvc(t, 250*time.Millisecond, &counts)
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	done := make(chan ArchiveVerdict, 1)
	go func() { done <- p.CheckWithinArchiveRoot(context.Background(), svc, "file1", stamp) }()
	time.Sleep(50 * time.Millisecond) // first walk holds the only shared slot

	// Distinct key (different account): queues for the slot,
	// cancelled while queued -> Uncertain, spawns no walk.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	v := p.CheckWithinArchiveRoot(ctx, svc, "file1", p.CaptureHealthStamp("b@example.com"))
	if !v.Uncertain {
		t.Fatalf("queued shared verdict = %+v, want Uncertain on cancel", v)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("queued shared check blocked %s past cancellation", elapsed)
	}
	// Duplicate of the running walk: joins as waiter (no slot),
	// its own cancellation returns Uncertain promptly.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	if v := p.CheckWithinArchiveRoot(ctx2, svc, "file1", stamp); !v.Uncertain {
		t.Fatalf("waiter verdict = %+v, want Uncertain on cancel", v)
	}
	if v := <-done; !v.Allowed {
		t.Fatalf("first shared verdict = %+v, want allowed", v)
	}
	if n := round6Count(&counts, "file1"); n != 1 {
		t.Fatalf("file1 fetches = %d, want 1 (queued/waiter checks spawned nothing)", n)
	}
}

// Round10: shared node fetches are bounded the same way.
func TestRound10SharedNodeSemaphore(t *testing.T) {
	oldNode := sharedNodeLimit
	sharedNodeLimit = 1
	defer func() { sharedNodeLimit = oldNode }()

	var counts sync.Map
	svc := round7SlowNodeSvc(t, 250*time.Millisecond, &counts)
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	done := make(chan error, 1)
	go func() {
		_, err := p.NodeInfo(context.Background(), svc, "file1", stamp)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond) // first fetch holds the only slot

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := p.NodeInfo(ctx, svc, "folder1", stamp); err == nil {
		t.Fatal("queued shared node fetch succeeded past cancellation")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	if _, err := p.NodeInfo(ctx2, svc, "file1", stamp); err == nil {
		t.Fatal("duplicate waiter succeeded past its own cancellation")
	}
	if err := <-done; err != nil {
		t.Fatalf("first shared node fetch err = %v", err)
	}
	if n := round6Count(&counts, "file1"); n != 1 {
		t.Fatalf("file1 fetches = %d, want 1", n)
	}
	if n := round6Count(&counts, "folder1"); n != 0 {
		t.Fatalf("folder1 fetches = %d, want 0 (queued fetch spawned nothing)", n)
	}
}

// Round10: find scans are bounded; a queued distinct-file scan
// cancelled while waiting probes nothing.
func TestRound10FindScanSemaphore(t *testing.T) {
	ClearFindCache()
	t.Cleanup(ClearFindCache)
	oldFind := findScanLimit
	findScanLimit = 1
	defer func() { findScanLimit = oldFind }()

	var counts sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		v, _ := counts.LoadOrStore(id, new(atomic.Int64))
		v.(*atomic.Int64).Add(1)
		select {
		case <-time.After(300 * time.Millisecond):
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
	p := guardTestPool(t)
	p.SetClient("a@example.com", svc)
	done := make(chan *Found, 1)
	go func() { done <- p.FindFile(context.Background(), "file404") }()
	time.Sleep(50 * time.Millisecond) // first scan holds the only slot

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if found := p.FindFile(ctx, "other404"); found != nil {
		t.Fatalf("queued scan found = %+v, want nil on cancel", found)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	if found := p.FindFile(ctx2, "file404"); found != nil {
		t.Fatalf("waiter found = %+v, want nil on cancel", found)
	}
	if found := <-done; found != nil {
		t.Fatalf("first scan found = %+v, want nil", found)
	}
	if n := round6Count(&counts, "file404"); n != 1 {
		t.Fatalf("file404 probes = %d, want 1", n)
	}
	if n := round6Count(&counts, "other404"); n != 0 {
		t.Fatalf("other404 probes = %d, want 0 (queued scan spawned nothing)", n)
	}
}

// Round10: fresh and shared semaphores are independent — filling
// one family never blocks (or deadlocks) the other. A walk holds
// its walk slot while taking node slots; node fetches never take
// walk slots, so there is no cycle.
func TestRound10FreshSharedSemaphoresIndependent(t *testing.T) {
	oldFreshWalk, oldFreshNode := freshWalkLimit, freshNodeLimit
	oldSharedWalk, oldSharedNode := sharedWalkLimit, sharedNodeLimit
	freshWalkLimit, freshNodeLimit = 1, 1
	sharedWalkLimit, sharedNodeLimit = 1, 1
	defer func() {
		freshWalkLimit, freshNodeLimit = oldFreshWalk, oldFreshNode
		sharedWalkLimit, sharedNodeLimit = oldSharedWalk, oldSharedNode
	}()

	p := guardTestPool(t)
	svc := fakeDriveSvc(t)
	stamp := p.CaptureHealthStamp("a@example.com")

	sharedWalk, sharedNode, _ := p.sharedSemaphores()
	releaseWalk, _ := acquireSlot(context.Background(), sharedWalk)
	releaseNode, _ := acquireSlot(context.Background(), sharedNode)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if v := p.CheckWithinArchiveRootFresh(ctx, svc, "file1", stamp); !v.Allowed {
		t.Fatalf("fresh verdict with shared slots full = %+v, want allowed", v)
	}
	releaseWalk()
	releaseNode()

	freshWalk, freshNode := p.freshSemaphores()
	releaseFreshWalk, _ := acquireSlot(context.Background(), freshWalk)
	releaseFreshNode, _ := acquireSlot(context.Background(), freshNode)
	defer releaseFreshWalk()
	defer releaseFreshNode()
	// Different account: node cache misses, shared node fetch runs.
	other := p.CaptureHealthStamp("b@example.com")
	if v := p.CheckWithinArchiveRoot(ctx, svc, "file1", other); !v.Allowed {
		t.Fatalf("shared verdict with fresh slots full = %+v, want allowed", v)
	}
}

// Round10: OAuth account count is capped in Load like service
// accounts: sorted prefix pools, extras degrade honestly.
func TestRound10OAuthAccountCap(t *testing.T) {
	old := maxOAuthAccounts
	maxOAuthAccounts = 2
	defer func() { maxOAuthAccounts = old }()

	p, _ := ownPool(t)
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		for _, email := range []string{"c@example.com", "a@example.com", "b@example.com"} {
			data[email] = TokenRecord{RefreshToken: "refresh-" + email,
				Scopes: []string{"https://www.googleapis.com/auth/drive"}}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	err := p.Load(context.Background())
	if !errors.Is(err, ErrPoolLoadDegraded) {
		t.Fatalf("over-cap Load err = %v, want degraded", err)
	}
	if !strings.Contains(err.Error(), "more than 2 OAuth accounts") {
		t.Fatalf("over-cap Load err = %v, want OAuth cap named", err)
	}
	if emails := p.Emails(); len(emails) != 2 || emails[0] != "a@example.com" || emails[1] != "b@example.com" {
		t.Fatalf("pooled emails = %v, want sorted prefix [a b]", emails)
	}
	// Records stay on disk: raising the cap pools all three.
	maxOAuthAccounts = 512
	if err := p.Load(context.Background()); err != nil {
		t.Fatalf("under-cap Load err = %v, want nil", err)
	}
	if emails := p.Emails(); len(emails) != 3 {
		t.Fatalf("pooled emails after cap raise = %v, want 3", emails)
	}
}

// Round10: negative ancestry verdicts expire in 30-60s; positive
// verdicts keep the full ancestryTTL.
func TestRound10NegativeAncestryTTL(t *testing.T) {
	if ancestryNegativeTTL < 30*time.Second || ancestryNegativeTTL > 60*time.Second {
		t.Fatalf("ancestryNegativeTTL = %s, want within 30-60s", ancestryNegativeTTL)
	}
	p := guardTestPool(t)
	before := time.Now()
	p.ancestrySet("a@example.com", "outside1", false)
	p.ancestrySet("a@example.com", "inside1", true)
	after := time.Now()
	p.ancestryMu.Lock()
	neg := p.ancestry[accountNodeKey{"a@example.com", "outside1"}]
	pos := p.ancestry[accountNodeKey{"a@example.com", "inside1"}]
	p.ancestryMu.Unlock()
	if neg.expires.Before(before.Add(ancestryNegativeTTL)) ||
		neg.expires.After(after.Add(ancestryNegativeTTL)) {
		t.Fatalf("negative expiry = %v, want ~now+%s", neg.expires, ancestryNegativeTTL)
	}
	if pos.expires.Before(before.Add(ancestryTTL)) ||
		pos.expires.After(after.Add(ancestryTTL)) {
		t.Fatalf("positive expiry = %v, want ~now+%s", pos.expires, ancestryTTL)
	}
}

// Round10: revoked handling backs off — repeat errors for the
// same grant neither re-invalidate quota nor get rescanned by
// pool lookups inside the window; health stays sticky
// reconnect_required, and expiry re-arms everything.
func TestRound10RevokedBackoff(t *testing.T) {
	ClearFindCache()
	t.Cleanup(ClearFindCache)
	p := guardTestPool(t)
	var aCounts sync.Map
	p.SetClient("a@example.com", round7SlowNodeSvc(t, 0, &aCounts))
	// b answers definitive 404 for everything.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]interface{}{"code": 404, "message": "not found"},
		})
	}))
	t.Cleanup(srv.Close)
	bSvc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	p.SetClient("b@example.com", bSvc)

	stamp := p.CaptureHealthStamp("a@example.com")
	revoked := errors.New("oauth2: cannot fetch token: invalid_grant")
	p.HandleAuthError(stamp, revoked)
	if status, _ := p.AccountHealth("a@example.com"); status != HealthReconnectRequired {
		t.Fatalf("health = %s, want reconnect_required", status)
	}
	if !p.revokedBackoffActive(stamp) {
		t.Fatal("revoked backoff not active after first handling")
	}

	// Repeat error inside the window: no quota re-invalidation.
	p.quotaMu.Lock()
	if p.quota == nil {
		p.quota = map[string]quotaEntry{}
	}
	p.quota["a@example.com"] = quotaEntry{expires: time.Now().Add(time.Minute)}
	p.quotaMu.Unlock()
	p.HandleAuthError(stamp, revoked)
	p.quotaMu.Lock()
	_, quotaKept := p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if !quotaKept {
		t.Fatal("repeat revoked error re-invalidated quota inside backoff window")
	}
	if status, _ := p.AccountHealth("a@example.com"); status != HealthReconnectRequired {
		t.Fatalf("health after repeat = %s, want sticky reconnect_required", status)
	}

	// Pool lookups skip the dead grant inside the window even
	// though its client could serve the file.
	if found := p.FindFile(context.Background(), "file1"); found != nil {
		t.Fatalf("FindFile during backoff = %+v, want nil (a skipped, b 404)", found)
	}
	if found := p.FindFileOwner(context.Background(), "file1"); found != nil {
		t.Fatalf("FindFileOwner during backoff = %+v, want nil (a skipped)", found)
	}
	if n := round6Count(&aCounts, "file1"); n != 0 {
		t.Fatalf("revoked account probed %d times during backoff, want 0", n)
	}

	// Window expiry: next error re-handles (quota invalidated
	// again) and lookups probe the account again.
	p.healthMu.Lock()
	mark := p.revokedBackoff["a@example.com"]
	mark.until = time.Now().Add(-time.Second)
	p.revokedBackoff["a@example.com"] = mark
	p.healthMu.Unlock()
	if p.revokedBackoffActive(stamp) {
		t.Fatal("revoked backoff still active after expiry")
	}
	if found := p.FindFile(context.Background(), "file1"); found == nil || found.Email != "a@example.com" {
		t.Fatalf("FindFile after backoff expiry = %+v, want hit via a", found)
	}
	p.HandleAuthError(stamp, revoked)
	p.quotaMu.Lock()
	_, quotaKept = p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if quotaKept {
		t.Fatal("revoked error after window expiry did not re-invalidate quota")
	}
	if !p.revokedBackoffActive(stamp) {
		t.Fatal("revoked backoff not re-armed after expiry handling")
	}

	// Reconnect (ClearHealth) clears mark and backoff.
	p.ClearHealth("a@example.com")
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Fatalf("health after ClearHealth = %s, want ok", status)
	}
	if p.revokedBackoffActive(p.CaptureHealthStamp("a@example.com")) {
		t.Fatal("revoked backoff survived ClearHealth")
	}
}

// Round10 LOW: pending-deduction pruning on upload adjustment is
// amortized (own expired prefix per append, cross-account prune
// throttled / past account scale), not O(all deductions) per
// upload; quotaAcctGen is sample-trimmed like the other
// per-account maps.
func TestRound10PendingDeductionPruneScope(t *testing.T) {
	p := guardTestPool(t)
	expired := time.Now().Add(-time.Minute)
	p.pendingDeductions = map[string]pendingDeductionList{
		"a@example.com":     {entries: []pendingQuotaDeduction{{bytes: 10, expires: expired}}, total: 10},
		"other@example.com": {entries: []pendingQuotaDeduction{{bytes: 10, expires: expired}}, total: 10},
	}
	p.pendingPruneAt = time.Now() // cross-account prune just ran
	p.AdjustQuotaAfterUpload("a@example.com", 100)
	if list := p.pendingDeductions["a@example.com"]; len(list.entries) != 1 || list.entries[0].bytes != 100 || list.total != 100 {
		t.Fatalf("own deductions = %+v, want only the new 100", list)
	}
	if _, ok := p.pendingDeductions["other@example.com"]; !ok {
		t.Fatal("other account pruned inside the throttle window (full scan is back)")
	}
	// Past account scale the full prune runs and reclaims
	// removed accounts' expired entries.
	for i := 0; i < quotaProbeSeqMax+10; i++ {
		p.pendingDeductions[fmt.Sprintf("u%d@example.com", i)] =
			pendingDeductionList{entries: []pendingQuotaDeduction{{bytes: 1, expires: expired}}, total: 1}
	}
	p.AdjustQuotaAfterUpload("a@example.com", 50)
	if len(p.pendingDeductions) != 1 {
		t.Fatalf("pendingDeductions accounts = %d after full prune, want 1", len(p.pendingDeductions))
	}

	p.quotaMu.Lock()
	p.quotaAcctGen = map[string]uint64{}
	for i := 0; i < quotaProbeSeqMax+10; i++ {
		p.quotaAcctGen[fmt.Sprintf("u%d@example.com", i)] = 1
	}
	p.bumpQuotaAcctGenLocked("a@example.com")
	size := len(p.quotaAcctGen)
	p.quotaMu.Unlock()
	if size > quotaProbeSeqMax {
		t.Fatalf("quotaAcctGen size = %d, want <= %d", size, quotaProbeSeqMax)
	}
}
