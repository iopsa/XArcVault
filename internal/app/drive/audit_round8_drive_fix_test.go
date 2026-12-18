package drive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"
	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// MH1: fresh ancestry checks never join a walk that started
// before the caller — two concurrent fresh checks each fetch
// their own nodes.
func TestRound8FreshCheckDoesNotJoin(t *testing.T) {
	var counts sync.Map
	svc := round7SlowNodeSvc(t, 150*time.Millisecond, &counts)
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	results := make(chan ArchiveVerdict, 2)
	go func() { results <- p.CheckWithinArchiveRootFresh(context.Background(), svc, "file1", stamp) }()
	time.Sleep(50 * time.Millisecond) // first walk in flight
	go func() { results <- p.CheckWithinArchiveRootFresh(context.Background(), svc, "file1", stamp) }()
	for i := 0; i < 2; i++ {
		if v := <-results; !v.Allowed {
			t.Fatalf("fresh verdict = %+v, want allowed", v)
		}
	}
	n, _ := counts.Load("file1")
	if got := n.(*atomic.Int64).Load(); got != 2 {
		t.Fatalf("file1 fetches = %d, want 2 (fresh checks must not join)", got)
	}
}

// M2: young tombstones are never pruned by count; aged ones are.
func TestRound8TombstoneMinLifetime(t *testing.T) {
	var ts deleteTombstones[string]
	ts.byID = map[string]tombstoneMark{}
	now := time.Now()
	for i := 0; i < ancestryMaxSize; i++ {
		ts.counter++
		id := fmt.Sprintf("f%d", i)
		ts.byID[id] = tombstoneMark{seq: ts.counter, at: now}
		ts.queue = append(ts.queue, tombstoneQueueEntry[string]{id: id, seq: ts.counter, at: now})
	}
	ts.mark("new")
	if !ts.deletedAfter("f0", 0) {
		t.Fatal("young tombstone pruned by count (deleted verdict could resurrect)")
	}
	// Age f0 past the lifetime: next mark may prune it.
	mark := ts.byID["f0"]
	mark.at = now.Add(-tombstoneMinLifetime - time.Second)
	ts.byID["f0"] = mark
	ts.queue[0].at = mark.at
	ts.mark("newer")
	if ts.deletedAfter("f0", 0) {
		t.Fatal("aged tombstone not pruned past cap")
	}
}

// M3: cache stores validate the grant stamp — a pre-reconnect
// stamp cannot refill caches after the generation bumped.
func TestRound8StampValidatedStores(t *testing.T) {
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	p.ClearHealth("a@example.com") // reconnect: generation bump

	seq := p.beginMetaFetch("a@example.com", "file1")
	p.metaSetSeqStamp(stamp, "file1", []string{"abc"}, p.metaGeneration(), seq)
	if _, ok := p.metaGet("a@example.com", "file1"); ok {
		t.Fatal("stale-stamp meta store landed")
	}
	nodeSeq := beginNodeMetaFetch(p, "a@example.com", "file1")
	nodeMetaSetSeqStamp(p, stamp, "file1", nodeMeta{parents: []string{"abc"}}, nodeMetaGeneration(p), nodeSeq)
	if _, ok := nodeMetaGet(p, "a@example.com", "file1"); ok {
		t.Fatal("stale-stamp node store landed")
	}
	ancSeq := p.beginAncestryFetch("a@example.com", "file1")
	p.ancestrySetSeqVisited(stamp, "file1", false, p.ancestryGeneration(), ancSeq, "abc", proofWith("file1"))
	if _, ok := p.ancestryGet("a@example.com", "file1", "abc"); ok {
		t.Fatal("stale-stamp ancestry store landed")
	}
	// Current stamp stores fine.
	cur := p.CaptureHealthStamp("a@example.com")
	seq = p.beginMetaFetch("a@example.com", "file1")
	p.metaSetSeqStamp(cur, "file1", []string{"abc"}, p.metaGeneration(), seq)
	if _, ok := p.metaGet("a@example.com", "file1"); !ok {
		t.Fatal("current-stamp meta store dropped")
	}
}

// ML2: deleting a failed sibling branch mid-walk does not turn
// a verdict proven via another parent Uncertain.
func TestRound8ProofChainSiblingDelete(t *testing.T) {
	p := guardTestPool(t)
	var once sync.Once
	nodes := map[string]map[string]interface{}{
		"abc":   {"parents": []string{}, "trashed": false, "mimeType": FolderMimeType},
		"bad":   {"parents": []string{}, "trashed": false, "mimeType": FolderMimeType},
		"good":  {"parents": []string{"abc"}, "trashed": false, "mimeType": FolderMimeType},
		"file1": {"parents": []string{"bad", "good"}, "trashed": false, "mimeType": "text/plain"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		if id == "good" {
			once.Do(func() { p.AncestryDelete("bad") })
		}
		node, ok := nodes[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(node)
	}))
	t.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	stamp := p.CaptureHealthStamp("a@example.com")
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", stamp); !v.Allowed {
		t.Fatalf("verdict = %+v, want allowed (sibling delete is outside proof chain)", v)
	}
}

// ML4: delete invalidation is lazy (tombstone + entry deleteSeq),
// not a full-map scan; reads still miss after delete.
func TestRound8LazyDeleteInvalidation(t *testing.T) {
	p := guardTestPool(t)
	p.metaSetGen("a@example.com", "file1", []string{"abc"}, p.metaGeneration())
	nodeMetaSetGen(p, "a@example.com", "file1", nodeMeta{parents: []string{"abc"}}, nodeMetaGeneration(p))
	p.ancestrySetGen("a@example.com", "file1", false, p.ancestryGeneration(), "abc")
	p.MetaDelete("file1")
	p.AncestryDelete("file1")
	if _, ok := p.metaGet("a@example.com", "file1"); ok {
		t.Fatal("meta entry served after delete")
	}
	if _, ok := nodeMetaGet(p, "a@example.com", "file1"); ok {
		t.Fatal("node entry served after delete")
	}
	if _, ok := p.ancestryGet("a@example.com", "file1", "abc"); ok {
		t.Fatal("ancestry entry served after delete")
	}
}

// M1: revoked-grant quota probes back off instead of re-probing
// every poll; explicit invalidation clears the backoff.
func TestRound8QuotaRevokedBackoff(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]interface{}{"code": 401, "message": "token has been revoked"},
		})
	}))
	t.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	q := p.quotaFor(context.Background(), stamp, svc)
	if q.Health != HealthReconnectRequired {
		t.Fatalf("row = %+v, want reconnect_required", q)
	}
	q = p.quotaFor(context.Background(), stamp, svc)
	if q.Health != HealthReconnectRequired || calls.Load() != 1 {
		t.Fatalf("backoff row = %+v calls=%d, want served backoff, 1 probe", q, calls.Load())
	}
	p.InvalidateQuota("a@example.com")
	_ = p.quotaFor(context.Background(), stamp, svc)
	if calls.Load() != 2 {
		t.Fatalf("probes after invalidation = %d, want 2 (backoff cleared)", calls.Load())
	}
}

// Probe cancel on invalidate: the detached probe stops instead
// of running to timeout in parallel with its replacement, the
// cancellation does not create a backoff, and (round 9) the
// waiter re-probes instead of returning the cancelled row.
func TestRound8InvalidateCancelsProbe(t *testing.T) {
	var calls atomic.Int64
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
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	done := make(chan AccountQuota, 1)
	go func() { done <- p.quotaFor(context.Background(), stamp, svc) }()
	time.Sleep(100 * time.Millisecond)
	p.InvalidateQuota("a@example.com")
	select {
	case q := <-done:
		if q.Free != 900 {
			t.Fatalf("waiter row after invalidate = %+v, want re-probed success", q)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("invalidated probe not cancelled / waiter did not re-probe")
	}
	if calls.Load() != 2 {
		t.Fatalf("probes = %d, want 2 (cancelled + re-probe, no backoff)", calls.Load())
	}
}

// ML5: a reconnect-required primary inside its revoked
// rescan backoff is excluded from FindFile instead of
// serializing the scan behind its timeout. (Round11: after
// the backoff expires it re-enters the parallel scan last —
// see TestRound11FindFilePrimaryBackoffExpiry.)
func TestRound8FindFileUnhealthyPrimary(t *testing.T) {
	ClearFindCache()
	t.Cleanup(ClearFindCache)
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
	bSvc := fakeDriveSvc(t)
	p.SetClient("a@example.com", aSvc)
	p.SetClient("b@example.com", bSvc)
	// Arm the revoked backoff the way production does:
	// HandleAuthError marks reconnect_required AND the
	// backoff window during which scans skip the account.
	p.HandleAuthError(p.CaptureHealthStamp("a@example.com"),
		errors.New("oauth2: cannot fetch token: invalid_grant"))
	start := time.Now()
	found := p.FindFile(context.Background(), "file1")
	if found == nil || found.Email != "b@example.com" {
		t.Fatalf("found = %+v, want b@example.com", found)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("FindFile took %s behind dead primary", elapsed)
	}
	if aCalls.Load() != 0 {
		t.Fatalf("dead primary probed %d times, want excluded", aCalls.Load())
	}
}

// ML3: rotation persistence backs off on any error, not only
// journal-pending.
func TestRound8RotationBackoffAllErrors(t *testing.T) {
	old := journalRotationRetryBackoff
	journalRotationRetryBackoff = 200 * time.Millisecond
	defer func() { journalRotationRetryBackoff = old }()

	p, tokensPath := ownPool(t)
	// Token store unreadable as a file: every persist fails.
	if err := os.MkdirAll(tokensPath, 0o700); err != nil {
		t.Fatal(err)
	}
	src := &persistingTokenSource{
		pool:    p,
		email:   "a@example.com",
		inner:   oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "at", RefreshToken: "refresh-rotated"}),
		current: "refresh-1",
	}
	if _, err := src.Token(); err != nil {
		t.Fatal(err)
	}
	src.mu.Lock()
	deadline := src.nextPersistRetry
	src.mu.Unlock()
	if deadline.IsZero() || time.Until(deadline) <= 0 {
		t.Fatalf("nextPersistRetry = %v, want backoff after persist error", deadline)
	}
	if _, err := src.Token(); err != nil {
		t.Fatal(err)
	}
	src.mu.Lock()
	again := src.nextPersistRetry
	src.mu.Unlock()
	if !again.Equal(deadline) {
		t.Fatalf("backoff deadline moved on throttled Token(): %v -> %v", deadline, again)
	}
}

// Credentials scan: bounded entries, sorted-prefix candidates.
func TestRound8ScanCredentialsDirBounded(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"d.json", "b.json", "a.json", "c.json", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldFiles, oldScan := maxCredentialsFiles, maxCredentialsScanEntries
	defer func() { maxCredentialsFiles, maxCredentialsScanEntries = oldFiles, oldScan }()
	maxCredentialsFiles = 2
	names, truncated, err := scanCredentialsDir(dir)
	if err != nil || truncated {
		t.Fatalf("scan = %v truncated=%v err=%v", names, truncated, err)
	}
	if strings.Join(names, ",") != "a.json,b.json,c.json" {
		t.Fatalf("names = %v, want sorted prefix a,b,c (cap+1)", names)
	}
	maxCredentialsScanEntries = 3
	if _, truncated, err := scanCredentialsDir(dir); err != nil || !truncated {
		t.Fatalf("truncated=%v err=%v, want scan cap truncation", truncated, err)
	}
}

// Degraded suppression re-arms when an attempted load hard-fails
// after a token-store change bypassed the cooldown.
func TestRound8DegradedRearmAfterStoreChange(t *testing.T) {
	p := guardTestPool(t)
	old := time.Now().Add(-time.Hour)
	p.refreshMu.Lock()
	p.lastDegradedRefresh = old
	p.degradedStoreGen = 0
	p.refreshMu.Unlock()
	p.tokenStoreGen.Store(1)
	p.recordLoadOutcome(errors.New("hard failure"), true)
	p.refreshMu.Lock()
	at, gen := p.lastDegradedRefresh, p.degradedStoreGen
	p.refreshMu.Unlock()
	if !at.After(old) || gen != 1 {
		t.Fatalf("degraded mark = %v gen %d, want re-armed at current store gen", at, gen)
	}
	if st := p.LoadStatus(); !st.Degraded || !st.ReloadDirty {
		t.Fatalf("LoadStatus = %+v, want degraded+dirty pair", st)
	}
}
