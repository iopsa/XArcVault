package drive

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"
	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// round7AboutSvc serves about.get after delay (or request
// cancellation), counting calls.
func round7AboutSvc(t *testing.T, delay time.Duration, calls *atomic.Int64) *gdrive.Service {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls != nil {
			calls.Add(1)
		}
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

// M1: the leader's short deadline must not bound the shared
// probe, poison the error cache, or mark account health. The
// leader returns promptly on its own deadline; a waiter joining
// the same probe still gets the successful result, cached.
func TestRound7QuotaLeaderDeadlineDetached(t *testing.T) {
	var calls atomic.Int64
	svc := round7AboutSvc(t, 300*time.Millisecond, &calls)
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")

	leaderCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	leader := p.quotaFor(leaderCtx, stamp, svc)
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("leader blocked %s past its deadline", elapsed)
	}
	if leader.Free >= 0 || leader.Health != HealthError {
		t.Fatalf("leader row = %+v, want cancelled error row", leader)
	}
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Fatalf("health = %q after leader deadline, want ok (no mark)", status)
	}

	// Waiter joins the still-running detached probe.
	waiter := p.quotaFor(context.Background(), stamp, svc)
	if waiter.Free != 900 || waiter.Health != HealthOK {
		t.Fatalf("waiter row = %+v, want successful shared probe", waiter)
	}
	if calls.Load() != 1 {
		t.Fatalf("about probes = %d, want 1 shared probe", calls.Load())
	}
	p.quotaMu.Lock()
	cached, ok := p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if !ok || cached.val.Free != 900 {
		t.Fatalf("cached quota = %+v ok=%v, want successful row cached", cached, ok)
	}
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Fatalf("health = %q, want ok", status)
	}
}

// M1: a probe that hits quotaProbeTimeout returns a deadline
// error row that is NOT cached and does NOT mark health; the
// next caller re-probes instead of serving the poisoned row.
func TestRound7QuotaDeadlineRowNotCachedOrMarked(t *testing.T) {
	old := quotaProbeTimeout
	quotaProbeTimeout = 100 * time.Millisecond
	defer func() { quotaProbeTimeout = old }()

	var calls atomic.Int64
	slow := round7AboutSvc(t, 500*time.Millisecond, &calls)
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	q := p.quotaFor(context.Background(), stamp, slow)
	if q.Free >= 0 || q.Health != HealthError {
		t.Fatalf("timed-out row = %+v, want error row", q)
	}
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Fatalf("health = %q after probe timeout, want ok (no mark)", status)
	}
	p.quotaMu.Lock()
	_, cached := p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if cached {
		t.Fatal("deadline error row was cached (error cache poisoning)")
	}

	quotaProbeTimeout = old
	fast := round7AboutSvc(t, 0, &calls)
	// Round 8: the deadline failure backs off re-probes
	// (served row, no new Google call) instead of re-probing a
	// blackhole account every poll; explicit invalidation
	// clears the backoff and the next caller re-probes.
	before := calls.Load()
	q = p.quotaFor(context.Background(), stamp, fast)
	if q.Free >= 0 || calls.Load() != before {
		t.Fatalf("backoff row = %+v calls %d->%d, want served backoff without re-probe", q, before, calls.Load())
	}
	p.InvalidateQuota("a@example.com")
	q = p.quotaFor(context.Background(), stamp, fast)
	if q.Free != 900 || q.Health != HealthOK {
		t.Fatalf("re-probe row = %+v, want fresh success, not cached error", q)
	}
}

// M2: InvalidateQuota's coalescing decision snapshots the probe
// sequence under quotaMu: a probe that started since the last
// invalidation defeats coalescing (generation bumps past it),
// while a repeat with no probe since coalesces.
func TestRound7InvalidateQuotaCoalescingSequence(t *testing.T) {
	p := guardTestPool(t)
	p.InvalidateQuota("a@example.com")
	gen1 := p.quotaGenerationFor("a@example.com")

	// Repeat with nothing cached and no probe since: coalesced,
	// generation unchanged.
	p.InvalidateQuota("a@example.com")
	if gen := p.quotaGenerationFor("a@example.com"); gen.acct != gen1.acct {
		t.Fatalf("redundant invalidation bumped generation %d -> %d", gen1.acct, gen.acct)
	}

	// A probe starts; the next invalidation must NOT coalesce —
	// it has to bump past the in-flight probe.
	seq := p.beginQuotaProbe("a@example.com")
	p.InvalidateQuota("a@example.com")
	gen2 := p.quotaGenerationFor("a@example.com")
	if gen2.acct == gen1.acct {
		t.Fatal("invalidation coalesced despite a probe starting since the mark")
	}
	// The in-flight probe's store (pre-invalidation generation)
	// is dropped.
	p.storeQuotaProbe("a@example.com",
		AccountQuota{Email: "a@example.com", Free: 900, Health: HealthOK}, gen1, seq)
	p.quotaMu.Lock()
	_, cached := p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if cached {
		t.Fatal("probe store landed across invalidation")
	}

	// Concurrent begin/invalidate/store must be race-free and
	// never deadlock (run with -race for the data-race check).
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				s := p.beginQuotaProbe("a@example.com")
				p.InvalidateQuota("a@example.com")
				p.storeQuotaProbe("a@example.com",
					AccountQuota{Email: "a@example.com", Free: 1, Health: HealthOK},
					p.quotaGenerationFor("a@example.com"), s)
			}
		}()
	}
	wg.Wait()
}

// M5: degraded suppression/surfacing is cleared only by a
// successful clean swap — a cancelled or hard-failed Load that
// retains the degraded snapshot keeps it.
func TestRound7DegradedSuppressionOnlyClearedByCleanSwap(t *testing.T) {
	p, tokensPath := ownPool(t)
	store := `{
		"a@example.com": {"refresh_token": "enc:v2:not-valid-base64!!!"},
		"b@example.com": {"refresh_token": "refresh-b"}
	}`
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Load(context.Background()); !errors.Is(err, ErrPoolLoadDegraded) {
		t.Fatalf("Load err = %v, want degraded", err)
	}
	st := p.LoadStatus()
	if !st.ReloadDirty || !st.Degraded || st.LastDegradedLoadAt.IsZero() {
		t.Fatalf("LoadStatus = %+v, want dirty+degraded with timestamp", st)
	}
	p.refreshMu.Lock()
	degradedAt := p.lastDegradedRefresh
	p.refreshMu.Unlock()

	// Cancelled Load: nothing installed, degraded snapshot live.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Load err = %v, want context.Canceled", err)
	}
	if st := p.LoadStatus(); !st.Degraded {
		t.Fatalf("LoadStatus after cancel = %+v, want degraded retained", st)
	}

	// Hard-failed Load (corrupt store): previous degraded
	// snapshot retained, suppression mark and timestamp kept.
	if err := os.WriteFile(tokensPath, []byte(`{not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Load(context.Background()); err == nil || errors.Is(err, ErrPoolLoadDegraded) {
		t.Fatalf("corrupt-store Load err = %v, want hard failure", err)
	}
	if st := p.LoadStatus(); !st.Degraded || !st.ReloadDirty {
		t.Fatalf("LoadStatus after hard failure = %+v, want degraded+dirty retained", st)
	}
	p.refreshMu.Lock()
	kept := p.lastDegradedRefresh
	p.refreshMu.Unlock()
	if !kept.Equal(degradedAt) {
		t.Fatalf("degraded timestamp moved on hard failure: %v -> %v (cooldown must not extend)", degradedAt, kept)
	}
	if p.ClientByEmail("b@example.com") == nil {
		t.Fatal("degraded snapshot lost on hard failure")
	}

	// Clean swap clears degraded surfacing.
	if err := os.WriteFile(tokensPath, []byte(`{"b@example.com":{"refresh_token":"refresh-b"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Load(context.Background()); err != nil {
		t.Fatalf("clean Load err = %v", err)
	}
	if st := p.LoadStatus(); st.Degraded || st.ReloadDirty || !st.LastDegradedLoadAt.IsZero() {
		t.Fatalf("LoadStatus after clean swap = %+v, want clean", st)
	}
}

// M7: whitespace/U+FEFF refresh-token trimming is consistent
// across degenerate detection, seeding, fingerprinting and the
// rotation CAS.
func TestRound7WhitespaceRefreshTokenTrim(t *testing.T) {
	if !isDegenerateTokenRecord(TokenRecord{RefreshToken: "  \t ", Token: "\uFEFF"}) {
		t.Fatal("whitespace/FEFF-only record must be degenerate")
	}
	if isDegenerateTokenRecord(TokenRecord{RefreshToken: "   ", Token: " access "}) {
		t.Fatal("whitespace refresh + real access token must not be degenerate")
	}
	if got := seedRefreshToken(TokenRecord{RefreshToken: " \uFEFFrefresh-a\uFEFF "}); got != "refresh-a" {
		t.Fatalf("seedRefreshToken = %q, want trimmed", got)
	}
	if oauthTokenFingerprint(TokenRecord{RefreshToken: " refresh-a "}) !=
		oauthTokenFingerprint(TokenRecord{RefreshToken: "refresh-a"}) {
		t.Fatal("padded and clean refresh tokens must fingerprint identically")
	}

	// Load: padded refresh pools, whitespace-refresh+access
	// pools (access seeded), FEFF-only is degenerate/degraded.
	p, tokensPath := ownPool(t)
	store := `{
		"a@example.com": {"refresh_token": "  refresh-a  "},
		"b@example.com": {"refresh_token": "   ", "token": " access-b "},
		"c@example.com": {"refresh_token": "\ufeff", "token": " "}
	}`
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Load(context.Background()); !errors.Is(err, ErrPoolLoadDegraded) {
		t.Fatalf("Load err = %v, want degraded (degenerate c)", err)
	}
	if p.ClientByEmail("a@example.com") == nil || p.ClientByEmail("b@example.com") == nil {
		t.Fatal("padded-refresh / access-only accounts not pooled")
	}
	if p.ClientByEmail("c@example.com") != nil {
		t.Fatal("FEFF-only record pooled")
	}

	// Rotation CAS judges the stored token trimmed: a padded
	// stored grant matches the trimmed expected seed.
	p2, _ := ownPool(t)
	if err := p2.MutateTokens(func(data map[string]TokenRecord) error {
		data["a@example.com"] = TokenRecord{RefreshToken: " refresh-1 "}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	applied, err := p2.persistRotatedRefreshToken("a@example.com", "refresh-1", "refresh-2")
	if err != nil || !applied {
		t.Fatalf("persistRotatedRefreshToken applied=%v err=%v, want applied", applied, err)
	}
}

// M3: a changed-snapshot Load clears caches (inside the swap
// lock) and bumps the cache epoch; an identical snapshot keeps
// both.
func TestRound7LoadChangedSnapshotClearsCaches(t *testing.T) {
	p, _ := ownPool(t)
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["a@example.com"] = TokenRecord{RefreshToken: "refresh-1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	seedQuota := func() {
		p.quotaMu.Lock()
		p.quota["a@example.com"] = quotaEntry{
			val:     AccountQuota{Email: "a@example.com", Free: 5, Health: HealthOK},
			expires: time.Now().Add(time.Minute),
		}
		p.quotaMu.Unlock()
	}
	seedQuota()
	epoch := p.cacheEpoch.Load()
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p.cacheEpoch.Load() != epoch {
		t.Fatal("identical snapshot bumped cache epoch / cleared caches")
	}
	p.quotaMu.Lock()
	_, cached := p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if !cached {
		t.Fatal("identical snapshot cleared quota cache")
	}

	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["a@example.com"] = TokenRecord{RefreshToken: "refresh-2"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p.cacheEpoch.Load() == epoch {
		t.Fatal("changed snapshot did not bump cache epoch")
	}
	p.quotaMu.Lock()
	_, cached = p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if cached {
		t.Fatal("changed snapshot kept old-grant quota cache")
	}
}

// M4: journal-pending rotation persistence backs off per
// account instead of attempting+logging on every Token().
func TestRound7JournalRotationBackoff(t *testing.T) {
	old := journalRotationRetryBackoff
	journalRotationRetryBackoff = 200 * time.Millisecond
	defer func() { journalRotationRetryBackoff = old }()

	p, _ := ownPool(t)
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["a@example.com"] = TokenRecord{RefreshToken: "refresh-1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p.cfg.MarkJournalPending()
	src := &persistingTokenSource{
		pool:    p,
		email:   "a@example.com",
		inner:   oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "at", RefreshToken: "refresh-rotated"}),
		current: "refresh-1",
	}
	if _, err := src.Token(); err != nil {
		t.Fatal(err)
	}
	if src.current != "refresh-1" {
		t.Fatalf("persisted marker advanced to %q under journal-pending", src.current)
	}
	src.mu.Lock()
	deadline := src.nextPersistRetry
	src.mu.Unlock()
	if deadline.IsZero() || time.Until(deadline) <= 0 {
		t.Fatalf("nextPersistRetry = %v, want future backoff deadline", deadline)
	}
	// Immediate repeat: no new attempt (deadline unchanged).
	if _, err := src.Token(); err != nil {
		t.Fatal(err)
	}
	src.mu.Lock()
	again := src.nextPersistRetry
	src.mu.Unlock()
	if !again.Equal(deadline) {
		t.Fatalf("backoff deadline moved on throttled Token(): %v -> %v", deadline, again)
	}
	// After the backoff, Token() retries (deadline extends).
	time.Sleep(250 * time.Millisecond)
	if _, err := src.Token(); err != nil {
		t.Fatal(err)
	}
	src.mu.Lock()
	retried := src.nextPersistRetry
	src.mu.Unlock()
	if !retried.After(deadline) {
		t.Fatalf("no retry after backoff: deadline %v -> %v", deadline, retried)
	}
}

// round7SlowNodeSvc serves files.get with a per-node delay.
func round7SlowNodeSvc(t *testing.T, delay time.Duration, counts *sync.Map) *gdrive.Service {
	t.Helper()
	nodes := map[string]map[string]interface{}{
		"abc":     {"parents": []string{}, "trashed": false, "mimeType": FolderMimeType},
		"folder1": {"parents": []string{"abc"}, "trashed": false, "mimeType": FolderMimeType},
		"file1":   {"parents": []string{"folder1"}, "trashed": false, "mimeType": "text/plain", "name": "file1"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		if counts != nil {
			v, _ := counts.LoadOrStore(id, new(atomic.Int64))
			v.(*atomic.Int64).Add(1)
		}
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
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
	return svc
}

// M6: AncestryDelete scopes to the deleted file — an unrelated
// delete does not kill an in-flight walk; deleting a visited
// ancestor makes the verdict Uncertain.
func TestRound7AncestryDeleteScoped(t *testing.T) {
	p := guardTestPool(t)
	svc := round7SlowNodeSvc(t, 100*time.Millisecond, nil)
	stamp := p.CaptureHealthStamp("a@example.com")

	done := make(chan ArchiveVerdict, 1)
	go func() { done <- p.CheckWithinArchiveRoot(context.Background(), svc, "file1", stamp) }()
	time.Sleep(50 * time.Millisecond)
	p.AncestryDelete("unrelated-file")
	if v := <-done; !v.Allowed {
		t.Fatalf("verdict after unrelated delete = %+v, want allowed (walk not killed)", v)
	}

	p2 := guardTestPool(t)
	done2 := make(chan ArchiveVerdict, 1)
	go func() { done2 <- p2.CheckWithinArchiveRoot(context.Background(), svc, "file1", stamp) }()
	time.Sleep(150 * time.Millisecond) // file1 fetched, folder1 in flight
	p2.AncestryDelete("folder1")
	if v := <-done2; v.Allowed || !v.Uncertain {
		t.Fatalf("verdict after visited-ancestor delete = %+v, want uncertain", v)
	}
}

// Perf: concurrent FindFile and ancestry checks singleflight.
func TestRound7FindAndAncestrySingleflight(t *testing.T) {
	ClearFindCache()
	defer ClearFindCache()
	var counts sync.Map
	svc := round7SlowNodeSvc(t, 100*time.Millisecond, &counts)
	p := guardTestPool(t)
	p.clients = map[string]*gdrive.Service{"a@example.com": svc}
	p.emails = []string{"a@example.com"}
	p.oauthSet = map[string]bool{}

	var wg sync.WaitGroup
	founds := make([]*Found, 8)
	for i := range founds {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			founds[i] = p.FindFile(context.Background(), "file1")
		}(i)
	}
	wg.Wait()
	for i, f := range founds {
		if f == nil || f.Email != "a@example.com" {
			t.Fatalf("found[%d] = %+v, want a@example.com", i, f)
		}
	}
	if n := round6Count(&counts, "file1"); n != 1 {
		t.Fatalf("files.get(file1) = %d, want 1 shared scan", n)
	}

	// Ancestry: fresh pool (empty node cache), concurrent checks
	// share one walk — each node fetched once.
	counts = sync.Map{}
	p2 := guardTestPool(t)
	stamp := p2.CaptureHealthStamp("a@example.com")
	verdicts := make([]ArchiveVerdict, 8)
	for i := range verdicts {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			verdicts[i] = p2.CheckWithinArchiveRoot(context.Background(), svc, "file1", stamp)
		}(i)
	}
	wg.Wait()
	for i, v := range verdicts {
		if !v.Allowed {
			t.Fatalf("verdict[%d] = %+v, want allowed", i, v)
		}
	}
	for _, id := range []string{"file1", "folder1", "abc"} {
		if n := round6Count(&counts, id); n != 1 {
			t.Fatalf("files.get(%s) = %d, want 1 shared walk", id, n)
		}
	}
}

// Perf: cache eviction is bounded/sampled, not a wholesale reset.
func TestRound7CacheEvictionNotWholesale(t *testing.T) {
	p := guardTestPool(t)
	p.ancestryMu.Lock()
	for i := 0; i < ancestryMaxSize+10; i++ {
		key := accountNodeKey{email: "a@example.com", id: strings.Repeat("x", 4) + string(rune(i))}
		p.ancestry[key] = ancestryEntry{allowed: true, root: "abc", expires: time.Now().Add(time.Hour)}
	}
	newKey := accountNodeKey{email: "a@example.com", id: "newfile"}
	p.trimAncestryLocked(newKey)
	p.storeAncestryLocked(newKey, true, "abc", proofWith("newfile"))
	size := len(p.ancestry)
	_, hasNew := p.ancestry[accountNodeKey{email: "a@example.com", id: "newfile"}]
	p.ancestryMu.Unlock()
	if !hasNew {
		t.Fatal("new entry not stored at cap")
	}
	if size == 1 || size > ancestryMaxSize {
		t.Fatalf("ancestry size after eviction = %d, want bounded sample eviction (not wholesale, not over cap)", size)
	}
}

// Perf: credentials file count cap degrades instead of parsing
// unbounded candidate files; cancelled Load stops the SA scan.
func TestRound7CredentialsFileCap(t *testing.T) {
	old := maxCredentialsFiles
	maxCredentialsFiles = 2
	defer func() { maxCredentialsFiles = old }()

	p, _ := ownPool(t)
	for _, name := range []string{"a.json", "b.json", "c.json"} {
		body := `{"type":"authorized_user","client_id":"x","client_secret":"y","refresh_token":"z"}`
		if err := os.WriteFile(p.cfg.CredentialsDir()+"/"+name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Load(context.Background()); !errors.Is(err, ErrPoolLoadDegraded) {
		t.Fatalf("over-cap Load err = %v, want degraded", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Load err = %v, want context.Canceled", err)
	}
}
