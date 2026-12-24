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

	"drivestash/internal/app/config"

	"golang.org/x/oauth2"
	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// round6Pool is ownPool with extra config JSON fields.
func round6Pool(t *testing.T, extra string) (*Pool, string) {
	t.Helper()
	dir := t.TempDir()
	creds := filepath.Join(dir, "credentials")
	if err := os.MkdirAll(creds, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", creds)
	cfgPath := filepath.Join(dir, "oauth_config.json")
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"abc"` + extra + `}`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	return NewPool(cfg), filepath.Join(creds, "oauth_tokens.json")
}

// round6NodeSvc serves files.get for nodes (id -> parents/trashed),
// counting calls per id when counts is non-nil. Ids in fail get 403.
func round6NodeSvc(t *testing.T, nodes map[string]map[string]interface{}, fail map[string]bool, counts *sync.Map) *gdrive.Service {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		if counts != nil {
			v, _ := counts.LoadOrStore(id, new(atomic.Int64))
			v.(*atomic.Int64).Add(1)
		}
		if fail[id] {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": 403, "message": "forbidden"},
			})
			return
		}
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

func round6Count(counts *sync.Map, id string) int64 {
	v, ok := counts.Load(id)
	if !ok {
		return 0
	}
	return v.(*atomic.Int64).Load()
}

// H1: a degraded Load installs its snapshot — ReloadThrottled
// reports success, repeat throttled reloads are suppressed (no
// full Load thrash, no cache clear on the identical snapshot)
// until the token store changes, and RemoveAccount succeeds
// with a warning instead of erroring.
func TestRound6DegradedReloadThrottledAndRemoveAccount(t *testing.T) {
	p, tokensPath := ownPool(t)
	store := `{
		"a@example.com": {"refresh_token": "enc:v2:not-valid-base64!!!"},
		"b@example.com": {"refresh_token": "refresh-b"}
	}`
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	loads := 0
	loadAfterTokensReadHook = func() { loads++ }
	defer func() { loadAfterTokensReadHook = nil }()

	if !p.ReloadThrottled(context.Background()) {
		t.Fatal("degraded reload did not report installed snapshot")
	}
	if !p.ReloadDirty() || p.Size() != 1 {
		t.Fatalf("dirty=%v size=%d, want dirty with 1 pooled account", p.ReloadDirty(), p.Size())
	}
	// Identical degraded repeat: caches survive, throttled
	// repeat does not re-run Load at all.
	p.quotaMu.Lock()
	p.quota["b@example.com"] = quotaEntry{
		val:     AccountQuota{Email: "b@example.com", Free: 5, Health: HealthOK},
		expires: time.Now().Add(time.Minute),
	}
	p.quotaMu.Unlock()
	if err := p.Load(context.Background()); !errors.Is(err, ErrPoolLoadDegraded) {
		t.Fatalf("repeat Load err = %v, want degraded", err)
	}
	p.quotaMu.Lock()
	_, cached := p.quota["b@example.com"]
	p.quotaMu.Unlock()
	if !cached {
		t.Fatal("identical degraded snapshot cleared caches")
	}
	before := loads
	if p.ReloadThrottled(context.Background()) {
		t.Fatal("suppressed degraded repeat reported a fresh reload")
	}
	if loads != before {
		t.Fatalf("degraded repeat re-ran Load (%d -> %d)", before, loads)
	}
	// A token-store change bypasses the degraded cooldown.
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["c@example.com"] = TokenRecord{RefreshToken: "refresh-c"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !p.ReloadThrottled(context.Background()) {
		t.Fatal("token-store change did not bypass degraded cooldown")
	}
	if loads == before || p.ClientByEmail("c@example.com") == nil {
		t.Fatal("bypassed reload did not pool the new account")
	}
	// RemoveAccount: removal pooled despite the degraded other
	// account — nil, not an error.
	if err := p.RemoveAccount(context.Background(), "b@example.com"); err != nil {
		t.Fatalf("RemoveAccount under degraded pool: %v", err)
	}
	if p.ClientByEmail("b@example.com") != nil {
		t.Fatal("removed account still pooled")
	}
}

// H2+M2: ancestry negatives are keyed by account and root, and
// a store against a stale root is dropped.
func TestRound6AncestryNegativeAccountAndRoot(t *testing.T) {
	p := guardTestPool(t) // root abc
	gen := p.ancestryGeneration()
	seq := p.beginAncestryFetch("a@example.com", "fileX")
	p.ancestrySetSeq("a@example.com", "fileX", false, gen, seq, "abc")
	if allowed, ok := p.ancestryGet("b@example.com", "fileX", "abc"); ok {
		t.Fatalf("negative verdict leaked across accounts: allowed=%v", allowed)
	}
	if _, ok := p.ancestryGet("a@example.com", "fileX", "other-root"); ok {
		t.Fatal("negative verdict served under a different root")
	}
	// The root-mismatch read dropped the entry; re-store, then a
	// stale-root store must not overwrite it.
	seq = p.beginAncestryFetch("a@example.com", "fileX")
	p.ancestrySetSeq("a@example.com", "fileX", false, gen, seq, "abc")
	seq = p.beginAncestryFetch("a@example.com", "fileX")
	p.ancestrySetSeq("a@example.com", "fileX", true, gen, seq, "other-root")
	if allowed, ok := p.ancestryGet("a@example.com", "fileX", "abc"); !ok || allowed {
		t.Fatalf("stale-root store overwrote verdict: allowed=%v ok=%v", allowed, ok)
	}
	// End to end: file1 is inside the archive, but account a has
	// a certain-negative cached; account b must still walk and
	// be allowed.
	svc := fakeDriveSvc(t)
	seq = p.beginAncestryFetch("a@example.com", "file1")
	p.ancestrySetSeq("a@example.com", "file1", false, p.ancestryGeneration(), seq, "abc")
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", p.CaptureHealthStamp("a@example.com")); v.Allowed || v.Uncertain {
		t.Fatalf("cached negative verdict = %+v, want certain not-allowed", v)
	}
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", p.CaptureHealthStamp("b@example.com")); !v.Allowed {
		t.Fatalf("other account verdict = %+v, want allowed via walk", v)
	}
}

// M2: node/meta caches are per account and parents slices are
// copied on store and on read.
func TestRound6NodeMetaPerAccountAndParentsCopy(t *testing.T) {
	p := guardTestPool(t)
	nodesA := map[string]map[string]interface{}{
		"file1": {"parents": []string{"folder1"}, "trashed": false, "mimeType": "text/plain"},
	}
	nodesB := map[string]map[string]interface{}{
		"file1": {"parents": []string{"sharedFolder"}, "trashed": true, "mimeType": "text/plain"},
	}
	svcA := round6NodeSvc(t, nodesA, nil, nil)
	svcB := round6NodeSvc(t, nodesB, nil, nil)
	ctx := context.Background()
	infoA, err := p.NodeInfo(ctx, svcA, "file1", p.CaptureHealthStamp("a@example.com"))
	if err != nil || len(infoA.Parents) != 1 || infoA.Parents[0] != "folder1" || infoA.Trashed {
		t.Fatalf("account A node = %+v err=%v", infoA, err)
	}
	infoB, err := p.NodeInfo(ctx, svcB, "file1", p.CaptureHealthStamp("b@example.com"))
	if err != nil || len(infoB.Parents) != 1 || infoB.Parents[0] != "sharedFolder" || !infoB.Trashed {
		t.Fatalf("account B node poisoned by A cache: %+v err=%v", infoB, err)
	}
	// Mutating a returned parents slice must not corrupt caches.
	infoA.Parents[0] = "evil"
	again, err := p.NodeInfo(ctx, svcA, "file1", p.CaptureHealthStamp("a@example.com"))
	if err != nil || again.Parents[0] != "folder1" {
		t.Fatalf("cached parents mutated via returned slice: %+v err=%v", again, err)
	}
	parents, ok := p.metaGet("a@example.com", "file1")
	if !ok {
		t.Fatal("meta cache miss for account A")
	}
	parents[0] = "evil"
	parents, ok = p.metaGet("a@example.com", "file1")
	if !ok || parents[0] != "folder1" {
		t.Fatalf("meta parents mutated via returned slice: %v", parents)
	}
	if _, ok := p.metaGet("c@example.com", "file1"); ok {
		t.Fatal("meta cache leaked across accounts")
	}
}

// M3: rotation under journal-pending does not advance the
// persisted marker (retry after clear), and a needed reseal
// under journal-pending surfaces as degraded, not silent nil.
func TestRound6JournalRotationAndReseal(t *testing.T) {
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
	tok, err := src.Token()
	if err != nil || tok.RefreshToken != "refresh-rotated" {
		t.Fatalf("Token() = %+v err=%v", tok, err)
	}
	if src.current != "refresh-1" {
		t.Fatalf("persisted marker advanced to %q under journal-pending; rotation would never retry", src.current)
	}

	// Plaintext store + journal-pending: reseal is needed but
	// cannot write — degraded, account still pooled.
	p2, tokensPath2 := ownPool(t)
	if err := os.WriteFile(tokensPath2, []byte(`{"b@example.com":{"refresh_token":"refresh-b"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p2.cfg.MarkJournalPending()
	if err := p2.EnsureTokensEncrypted(); !errors.Is(err, config.ErrJournalPending) {
		t.Fatalf("EnsureTokensEncrypted err = %v, want ErrJournalPending", err)
	}
	if err := p2.Load(context.Background()); !errors.Is(err, ErrPoolLoadDegraded) {
		t.Fatalf("Load err = %v, want degraded (reseal deferred)", err)
	}
	if p2.ClientByEmail("b@example.com") == nil {
		t.Fatal("account not pooled under journal-pending degraded load")
	}
	raw, err := os.ReadFile(tokensPath2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "refresh-b") {
		t.Fatal("token store rewritten under journal-pending")
	}
}

// M4: lockMutexCtx honours a cancellable context without a
// deadline and rechecks cancellation after TryLock; the token
// read wait is ctx-bounded.
func TestRound6LockMutexCtxAndBoundedRead(t *testing.T) {
	var mu sync.Mutex
	mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	if err := lockMutexCtx(ctx, &mu); !errors.Is(err, context.Canceled) {
		t.Fatalf("lockMutexCtx err = %v, want context.Canceled", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("lockMutexCtx blocked past cancellation (no-deadline ctx)")
	}
	mu.Unlock()
	// Already-cancelled ctx must not acquire a free mutex.
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if err := lockMutexCtx(ctx2, &mu); !errors.Is(err, context.Canceled) {
		t.Fatalf("lockMutexCtx cancelled err = %v", err)
	}
	if !mu.TryLock() {
		t.Fatal("lockMutexCtx left the mutex locked after cancellation")
	}
	mu.Unlock()

	p, _ := ownPool(t)
	p.tokenMu.Lock()
	ctx3, cancel3 := context.WithCancel(context.Background())
	cancel3()
	if _, _, _, _, err := p.readTokensWithSkipped(ctx3); !errors.Is(err, context.Canceled) {
		t.Fatalf("readTokensWithSkipped err = %v, want context.Canceled", err)
	}
	p.tokenMu.Unlock()
}

// M5 + perf: quotaFor overlays current health and cap for every
// caller, concurrent misses singleflight, and invalidation is
// per-account.
func TestRound6QuotaOverlayCapSingleflightPerAccountGen(t *testing.T) {
	// Health overlay + upload selection.
	p := guardTestPool(t)
	svc := fakeAboutSvc(t, 0)
	p.clients = map[string]*gdrive.Service{"a@example.com": svc}
	p.emails = []string{"a@example.com"}
	p.quotaMu.Lock()
	p.quota["a@example.com"] = quotaEntry{
		val:     AccountQuota{Email: "a@example.com", Limit: 1000, ActualLimit: 1000, Usage: 900, Free: 100, Health: HealthOK},
		expires: time.Now().Add(time.Minute),
	}
	p.quotaMu.Unlock()
	p.markHealth("a@example.com", HealthReconnectRequired, "dead grant")
	stamp := p.CaptureHealthStamp("a@example.com")
	if q := p.quotaFor(context.Background(), stamp, svc); q.Health != HealthReconnectRequired {
		t.Fatalf("quotaFor health = %q, want reconnect overlay", q.Health)
	}
	if _, _, err := p.BestUploadAccount(context.Background()); !errors.Is(err, ErrStorageFull) {
		t.Fatalf("BestUploadAccount err = %v, want ErrStorageFull (dead grant skipped)", err)
	}
	if err := p.ensureFreshQuota(context.Background(), "a@example.com"); err == nil {
		t.Fatal("ensureFreshQuota proved free space for a dead grant from cache")
	}

	// Cap sequencing: cached row embeds the old (uncapped) free.
	p2, _ := round6Pool(t, `,"account_storage_cap_bytes":5000`)
	p2.quotaMu.Lock()
	zero := int64(0)
	p2.quota["a@example.com"] = quotaEntry{
		val:     AccountQuota{Email: "a@example.com", Limit: 10000, ActualLimit: 10000, Usage: 1000, Free: 9000, Cap: &zero, Health: HealthOK},
		expires: time.Now().Add(time.Minute),
	}
	p2.quotaMu.Unlock()
	q := p2.quotaFor(context.Background(), p2.CaptureHealthStamp("a@example.com"), svc)
	if q.Limit != 5000 || q.Free != 4000 || q.Cap == nil || *q.Cap != 5000 {
		t.Fatalf("cap-sequenced quota = %+v, want limit/free/cap 5000/4000/5000", q)
	}
	r := p2.NewUploadReservation("a@example.com")
	defer r.Release()
	if r.Grow(context.Background(), 4001) {
		t.Fatal("reservation grew past the current cap using cached free")
	}
	if !r.Grow(context.Background(), 4000) {
		t.Fatal("reservation to exactly the capped free failed")
	}

	// Singleflight: 8 concurrent misses, one About.Get.
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(100 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"storageQuota": map[string]interface{}{"limit": "1000", "usage": "100"},
		})
	}))
	t.Cleanup(srv.Close)
	aboutSvc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	p3 := guardTestPool(t)
	stamp3 := p3.CaptureHealthStamp("a@example.com")
	var wg sync.WaitGroup
	results := make([]AccountQuota, 8)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = p3.quotaFor(context.Background(), stamp3, aboutSvc)
		}(i)
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("quota probes = %d, want 1 (singleflight)", calls.Load())
	}
	for i, res := range results {
		if res.Free != 900 {
			t.Fatalf("result %d free = %d, want 900", i, res.Free)
		}
	}

	// Per-account generation: invalidating A must not drop B's
	// in-flight probe store.
	p4 := guardTestPool(t)
	genA := p4.quotaGenerationFor("a@example.com")
	genB := p4.quotaGenerationFor("b@example.com")
	p4.InvalidateQuota("a@example.com")
	p4.storeQuotaGen("b@example.com", AccountQuota{Email: "b@example.com", Free: 7, Health: HealthOK}, genB)
	p4.storeQuotaGen("a@example.com", AccountQuota{Email: "a@example.com", Free: 9, Health: HealthOK}, genA)
	p4.quotaMu.Lock()
	_, hasA := p4.quota["a@example.com"]
	bFree := p4.quota["b@example.com"].val.Free
	p4.quotaMu.Unlock()
	if hasA {
		t.Fatal("stale probe for invalidated account stored")
	}
	if bFree != 7 {
		t.Fatalf("other account probe store dropped by A's invalidation: free=%d", bFree)
	}
}

// M6: typo'd service-account type and degenerate OAuth records
// degrade; unrelated JSON and access-token-only records do not.
func TestRound6DegradedTypoAndDegenerate(t *testing.T) {
	p, _ := ownPool(t)
	typo := `{"type":"service_acount","private_key":"-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n","client_email":"sa@example.com"}`
	if err := os.WriteFile(filepath.Join(p.cfg.CredentialsDir(), "typo.json"), []byte(typo), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Load(context.Background()); !errors.Is(err, ErrPoolLoadDegraded) {
		t.Fatalf("typo SA Load err = %v, want degraded", err)
	}
	if p.Size() != 0 {
		t.Fatalf("typo SA pooled: size=%d", p.Size())
	}

	p2, _ := ownPool(t)
	adc := `{"type":"authorized_user","client_id":"x","client_secret":"y","refresh_token":"z"}`
	if err := os.WriteFile(filepath.Join(p2.cfg.CredentialsDir(), "adc.json"), []byte(adc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p2.Load(context.Background()); err != nil {
		t.Fatalf("authorized_user JSON Load err = %v, want nil (intentional skip)", err)
	}

	p3, tokensPath3 := ownPool(t)
	store := `{
		"a@example.com": {"client_id": "x"},
		"b@example.com": {"refresh_token": "refresh-b"},
		"c@example.com": {"token": "access-only"}
	}`
	if err := os.WriteFile(tokensPath3, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p3.Load(context.Background()); !errors.Is(err, ErrPoolLoadDegraded) {
		t.Fatalf("degenerate OAuth Load err = %v, want degraded", err)
	}
	if p3.ClientByEmail("a@example.com") != nil {
		t.Fatal("degenerate record pooled")
	}
	if p3.ClientByEmail("b@example.com") == nil || p3.ClientByEmail("c@example.com") == nil {
		t.Fatal("usable records (refresh / access-only) not pooled")
	}
}

// M7: root reached at the depth cap is allowed, a trashed root
// is trashed, an unreadable root is uncertain (never allowed).
func TestRound6RootDepthTrashUnreadable(t *testing.T) {
	// Chain d0 -> d1 -> ... -> d24 -> abc(root): root sits at
	// depth 25, exactly the cap.
	nodes := map[string]map[string]interface{}{
		"abc": {"parents": []string{}, "trashed": false, "mimeType": FolderMimeType},
	}
	for i := 0; i <= 24; i++ {
		parent := "abc"
		if i < 24 {
			parent = fmt.Sprintf("d%d", i+1)
		}
		nodes[fmt.Sprintf("d%d", i)] = map[string]interface{}{
			"parents": []string{parent}, "trashed": false, "mimeType": FolderMimeType,
		}
	}
	p := guardTestPool(t)
	svc := round6NodeSvc(t, nodes, nil, nil)
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "d0", p.CaptureHealthStamp("a@example.com")); !v.Allowed {
		t.Fatalf("deep chain to root verdict = %+v, want allowed (root before depth cap)", v)
	}

	trashed := map[string]map[string]interface{}{
		"abc":   {"parents": []string{}, "trashed": true, "mimeType": FolderMimeType},
		"file1": {"parents": []string{"abc"}, "trashed": false, "mimeType": "text/plain"},
	}
	p2 := guardTestPool(t)
	svc2 := round6NodeSvc(t, trashed, nil, nil)
	if v := p2.CheckWithinArchiveRoot(context.Background(), svc2, "file1", p2.CaptureHealthStamp("a@example.com")); v.Allowed || !v.Trashed {
		t.Fatalf("trashed root verdict = %+v, want trashed", v)
	}

	unreadable := map[string]map[string]interface{}{
		"file1": {"parents": []string{"abc"}, "trashed": false, "mimeType": "text/plain"},
	}
	p3 := guardTestPool(t)
	svc3 := round6NodeSvc(t, unreadable, map[string]bool{"abc": true}, nil)
	if v := p3.CheckWithinArchiveRoot(context.Background(), svc3, "file1", p3.CaptureHealthStamp("a@example.com")); v.Allowed || !v.Uncertain {
		t.Fatalf("unreadable root verdict = %+v, want uncertain not-allowed", v)
	}
	if v := p3.CheckWithinArchiveRoot(context.Background(), svc3, "abc", p3.CaptureHealthStamp("a@example.com")); v.Allowed || !v.Uncertain {
		t.Fatalf("direct unreadable root verdict = %+v, want uncertain", v)
	}
}

// Perf: Load reuses unchanged clients and keeps caches on an
// identical snapshot; a changed grant rebuilds and clears.
func TestRound6LoadReuseUnchangedClient(t *testing.T) {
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
	svc1 := p.ClientByEmail("a@example.com")
	p.quotaMu.Lock()
	p.quota["a@example.com"] = quotaEntry{
		val:     AccountQuota{Email: "a@example.com", Free: 5, Health: HealthOK},
		expires: time.Now().Add(time.Minute),
	}
	p.quotaMu.Unlock()
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p.ClientByEmail("a@example.com") != svc1 {
		t.Fatal("unchanged grant client was rebuilt instead of reused")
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
	if p.ClientByEmail("a@example.com") == svc1 {
		t.Fatal("changed grant reused the old client")
	}
	p.quotaMu.Lock()
	_, cached = p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if cached {
		t.Fatal("changed snapshot kept stale quota cache")
	}
}

// Perf: FindFile probes the primary account first and only
// fans out on a primary miss.
func TestRound6FindFilePrimaryFirst(t *testing.T) {
	ClearFindCache()
	defer ClearFindCache()
	p, _ := round6Pool(t, `,"primary_download_account":"a@example.com"`)
	nodes := map[string]map[string]interface{}{
		"file1": {"name": "file1", "parents": []string{"abc"}, "trashed": false, "mimeType": "text/plain"},
	}
	var countsA, countsB sync.Map
	svcA := round6NodeSvc(t, nodes, nil, &countsA)
	svcB := round6NodeSvc(t, nodes, nil, &countsB)
	p.clients = map[string]*gdrive.Service{"a@example.com": svcA, "b@example.com": svcB}
	p.emails = []string{"b@example.com", "a@example.com"}
	p.oauthSet = map[string]bool{}

	found := p.FindFile(context.Background(), "file1")
	if found == nil || found.Email != "a@example.com" {
		t.Fatalf("found = %+v, want primary a@example.com", found)
	}
	if round6Count(&countsB, "file1") != 0 {
		t.Fatal("secondary account probed despite primary hit")
	}

	// Primary miss: fan out to the rest.
	ClearFindCache()
	svcMiss := round6NodeSvc(t, map[string]map[string]interface{}{}, nil, &countsA)
	p.clients["a@example.com"] = svcMiss
	found = p.FindFile(context.Background(), "file1")
	if found == nil || found.Email != "b@example.com" {
		t.Fatalf("found after primary miss = %+v, want b@example.com", found)
	}
	if round6Count(&countsB, "file1") != 1 {
		t.Fatal("secondary not probed after primary miss")
	}
}

// Perf: duplicated parents are deduped so they cannot burn the
// ancestry node budget.
func TestRound6AncestryDedupeParents(t *testing.T) {
	old := ancestryMaxNodes
	ancestryMaxNodes = 3
	defer func() { ancestryMaxNodes = old }()
	dup := make([]string, 50)
	for i := range dup {
		dup[i] = "folder1"
	}
	nodes := map[string]map[string]interface{}{
		"abc":     {"parents": []string{}, "trashed": false, "mimeType": FolderMimeType},
		"folder1": {"parents": []string{"abc"}, "trashed": false, "mimeType": FolderMimeType},
		"file1":   {"parents": dup, "trashed": false, "mimeType": "text/plain"},
	}
	p := guardTestPool(t)
	svc := round6NodeSvc(t, nodes, nil, nil)
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", p.CaptureHealthStamp("a@example.com")); !v.Allowed {
		t.Fatalf("duplicated-parents verdict = %+v, want allowed", v)
	}
}
