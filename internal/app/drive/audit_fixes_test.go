package drive

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// M2: rotating the OAuth client secret in Settings must reach
// existing accounts. A record under the configured client ID
// refreshes with the configured (rotated) secret, not the stale
// copy stored at connect time; a record under a different client
// ID keeps its own secret.
func TestOAuthClientSecretRotationReachesExistingAccounts(t *testing.T) {
	pool, _ := ownPool(t)
	if err := pool.cfg.ApplyOAuthCredentials("cfg.apps.googleusercontent.com", "cfg-secret-rotated", "https://example.com/cb"); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		rec  TokenRecord
		want string
	}{
		{"same client id, stale stored secret",
			TokenRecord{ClientID: "cfg.apps.googleusercontent.com", ClientSecret: "old-secret"},
			"cfg-secret-rotated"},
		{"padded same client id",
			TokenRecord{ClientID: "  cfg.apps.googleusercontent.com ", ClientSecret: "old-secret"},
			"cfg-secret-rotated"},
		{"no client id falls back to configured pair",
			TokenRecord{ClientSecret: "old-secret"},
			"cfg-secret-rotated"},
		{"different client id keeps its own secret",
			TokenRecord{ClientID: "other.apps.googleusercontent.com", ClientSecret: "other-secret"},
			"other-secret"},
		{"different client id, empty secret falls back",
			TokenRecord{ClientID: "other.apps.googleusercontent.com"},
			"cfg-secret-rotated"},
	}
	for _, tc := range cases {
		if got := pool.oauthClientSecret(tc.rec); got != tc.want {
			t.Errorf("%s: oauthClientSecret = %q, want %q", tc.name, got, tc.want)
		}
	}

	// No configured secret: the stored copy is all there is.
	bare, _ := ownPool(t)
	rec := TokenRecord{ClientID: "cfg.apps.googleusercontent.com", ClientSecret: "stored-secret"}
	if got := bare.oauthClientSecret(rec); got != "stored-secret" {
		t.Errorf("no configured secret: oauthClientSecret = %q, want stored-secret", got)
	}
}

// M3 (retry): a refresh-token rotation persisted while Load is
// building clients must not leave the pool seeded with the stale
// pre-rotation token — Load detects the moved token-store
// generation, discards the snapshot and retries from a fresh read.
func TestLoadRetriesWhenTokenStoreChangesDuringLoad(t *testing.T) {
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
	seed("refresh-old")
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.markHealth("a@example.com", HealthReconnectRequired, "dead grant")

	// During the next Load, after it read refresh-old, a rotation
	// to refresh-new is persisted (as an in-flight client's
	// persistingTokenSource would).
	rotated := false
	loadAfterTokensReadHook = func() {
		if rotated {
			return
		}
		rotated = true
		if _, err := p.persistRotatedRefreshToken("a@example.com", "refresh-old", "refresh-new"); err != nil {
			t.Errorf("persist rotation during load: %v", err)
		}
	}
	defer func() { loadAfterTokensReadHook = nil }()

	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !rotated {
		t.Fatal("load hook never ran")
	}
	// The installed client is seeded from the rotated token, not
	// the stale snapshot the first attempt built.
	p.mu.RLock()
	fp := p.oauthTokenFP["a@example.com"]
	p.mu.RUnlock()
	if want := oauthTokenFingerprint(TokenRecord{RefreshToken: "refresh-new"}); fp != want {
		t.Errorf("pooled token fingerprint = %q, want rotated token's %q", fp, want)
	}
	// And the sticky reconnect_required recorded against the old
	// token healed: the stored token differs from the one that died.
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Errorf("health after rotated-token load = %s, want ok (healed)", status)
	}
}

// M3 (sticky heal): reloading with the SAME token preserves a
// sticky reconnect_required (no whitewash), but reloading after
// the stored token changed clears it so a successful probe of the
// new grant can mark the account ok again.
func TestLoadHealsStickyHealthOnlyWhenTokenChanges(t *testing.T) {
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
	seed("refresh-old")
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	stamp := p.CaptureHealthStamp("a@example.com")
	p.markHealth("a@example.com", HealthReconnectRequired, "dead grant")

	// Same token reload: sticky mark survives.
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if status, _ := p.AccountHealth("a@example.com"); status != HealthReconnectRequired {
		t.Fatalf("same-token reload whitewashed health: %s", status)
	}

	// Stored token changed (rotation/reconnect): mark clears, and
	// a stamp captured against the old grant can no longer mark.
	seed("refresh-new")
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Fatalf("changed-token reload did not heal health: %s", status)
	}
	p.markHealthStamp(stamp, HealthReconnectRequired, "stale verdict")
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Fatalf("pre-heal stamp re-marked health: %s", status)
	}
	// A successful probe of the new grant now records ok.
	p.markHealth("a@example.com", HealthOK, "")
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Fatalf("health after ok probe = %s", status)
	}
}

// L16: a StorageStatus round in flight when the pool accounts
// change must not be served — neither to a caller arriving after
// the change nor to a waiter already joined to the old round.
func TestStorageStatusInvalidatedOnPoolChange(t *testing.T) {
	oldProbe, oldRound := quotaProbeTimeout, storageStatusRoundTimeout
	quotaProbeTimeout = 300 * time.Millisecond
	storageStatusRoundTimeout = 5 * time.Second
	defer func() { quotaProbeTimeout, storageStatusRoundTimeout = oldProbe, oldRound }()

	p := guardTestPool(t)
	p.SetClient("a@example.com", fakeAboutSvc(t, 10*time.Second))

	first := make(chan []AccountQuota, 1)
	go func() { first <- p.StorageStatus(context.Background()) }()

	// Wait until the first round is actually in flight.
	deadline := time.Now().Add(2 * time.Second)
	for {
		p.statusMu.Lock()
		inFlight := p.statusCall != nil
		p.statusMu.Unlock()
		if inFlight {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first StorageStatus round never started")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Pool change mid-round: a second account connects.
	p.SetClient("b@example.com", fakeAboutSvc(t, 0))

	second := p.StorageStatus(context.Background())
	if len(second) != 2 {
		t.Fatalf("post-change StorageStatus = %+v, want 2 accounts (old round served)", second)
	}
	select {
	case got := <-first:
		if len(got) != 2 {
			t.Fatalf("pre-change waiter got %+v, want the fresh 2-account round", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pre-change waiter never returned")
	}
}

// L17: per-key fetch sequencing for the node-metadata, parents,
// ancestry and find caches — a slow older fetch finishing after a
// newer one must not overwrite the fresher entry or reset its TTL,
// while fetches of different keys never block each other.
func TestPerKeyCacheSequencing(t *testing.T) {
	p := guardTestPool(t)
	gen := p.ancestryGeneration()

	// Node metadata.
	nodeGen := nodeMetaGeneration(p)
	oldSeq := beginNodeMetaFetch(p, "a@example.com", "file1")
	newSeq := beginNodeMetaFetch(p, "a@example.com", "file1")
	nodeMetaSetSeq(p, "a@example.com", "file1", nodeMeta{parents: []string{"fresh"}}, nodeGen, newSeq)
	freshNode, ok := nodeMetaGet(p, "a@example.com", "file1")
	if !ok {
		t.Fatal("fresh nodeMeta store did not land")
	}
	nodeMetaSetSeq(p, "a@example.com", "file1", nodeMeta{parents: []string{"stale"}}, nodeGen, oldSeq)
	gotNode, ok := nodeMetaGet(p, "a@example.com", "file1")
	if !ok || len(gotNode.parents) != 1 || gotNode.parents[0] != "fresh" {
		t.Fatalf("stale nodeMeta overwrote fresh: %+v", gotNode)
	}
	if !gotNode.expires.Equal(freshNode.expires) {
		t.Fatal("stale nodeMeta store reset the TTL")
	}
	// A different key is unaffected by file1's sequencing.
	otherSeq := beginNodeMetaFetch(p, "a@example.com", "file2")
	nodeMetaSetSeq(p, "a@example.com", "file2", nodeMeta{parents: []string{"x"}}, nodeGen, otherSeq)
	if _, ok := nodeMetaGet(p, "a@example.com", "file2"); !ok {
		t.Fatal("nodeMeta store for another key was blocked")
	}

	// Parents metadata.
	metaGen := p.metaGeneration()
	oldSeq = p.beginMetaFetch("a@example.com", "file1")
	newSeq = p.beginMetaFetch("a@example.com", "file1")
	p.metaSetSeq("a@example.com", "file1", []string{"fresh"}, metaGen, newSeq)
	p.metaSetSeq("a@example.com", "file1", []string{"stale"}, metaGen, oldSeq)
	if parents, ok := p.metaGet("a@example.com", "file1"); !ok || len(parents) != 1 || parents[0] != "fresh" {
		t.Fatalf("stale meta overwrote fresh: %v", parents)
	}

	// Ancestry verdicts.
	oldSeq = p.beginAncestryFetch("a@example.com", "file1")
	newSeq = p.beginAncestryFetch("a@example.com", "file1")
	p.ancestrySetSeq("a@example.com", "file1", true, gen, newSeq, "abc")
	p.ancestrySetSeq("a@example.com", "file1", false, gen, oldSeq, "abc")
	if allowed, ok := p.ancestryGet("a@example.com", "file1", "abc"); !ok || !allowed {
		t.Fatalf("stale ancestry verdict overwrote fresh: allowed=%v ok=%v", allowed, ok)
	}

	// Find cache.
	ClearFindCache()
	defer ClearFindCache()
	findGen := findCacheGeneration()
	oldSeq = beginFindFetch("file1")
	newSeq = beginFindFetch("file1")
	findCacheStoreSeq("file1", &Found{Email: "fresh@example.com"}, false, findGen, newSeq)
	findCacheStoreSeq("file1", nil, true, findGen, oldSeq)
	hit, cached := findCacheGet("file1")
	if !cached || hit == nil || hit.Email != "fresh@example.com" {
		t.Fatalf("stale find verdict overwrote fresh: hit=%+v cached=%v", hit, cached)
	}
	// And the reverse order: a stale found must not resurrect
	// over a fresher cached-missing.
	oldSeq = beginFindFetch("file2")
	newSeq = beginFindFetch("file2")
	findCacheStoreSeq("file2", nil, true, findGen, newSeq)
	findCacheStoreSeq("file2", &Found{Email: "stale@example.com"}, false, findGen, oldSeq)
	if hit, cached := findCacheGet("file2"); !cached || hit != nil {
		t.Fatalf("stale found overwrote fresh missing: hit=%+v cached=%v", hit, cached)
	}
}

// L18: ValidAccountEmail rejects control characters (including
// ANSI ESC and C1 controls), Unicode whitespace and invalid UTF-8,
// not just the ASCII whitespace the regexp's \s covers.
func TestValidAccountEmailRejectsControlChars(t *testing.T) {
	for _, email := range []string{
		"a\x1b[31m@example.com", // ANSI escape
		"a\x00@example.com",     // NUL
		"a\x07@example.com",     // BEL
		"a\x7f@example.com",     // DEL
		"a\u0085@example.com",   // C1 control (NEL)
		"a\u009b@example.com",   // C1 control (CSI)
		"a\u00a0@example.com",   // NBSP
		"a\u2003@example.com",   // em space
		"a\v@example.com",       // vertical tab
		"a\f@example.com",       // form feed
		"a\xff@example.com",     // invalid UTF-8
		"a@example.com\x1b",     // trailing ESC
		"a\u200b@example.com",   // zero-width space (Cf)
		"a\u202e@example.com",   // bidi override (Cf)
		"a\ufeff@example.com",   // BOM (Cf)
	} {
		if ValidAccountEmail(email) {
			t.Errorf("ValidAccountEmail(%q) = true, want false", email)
		}
	}
	if !ValidAccountEmail("a.b+c@sub.example.com") {
		t.Error("ordinary address rejected")
	}
}

// L19: duplicate service-account email files resolve
// deterministically — first file in sorted order wins — with a
// warning naming both files. Round-6 M6: the shadowed duplicate
// also degrades the load (an operator file is being ignored).
func TestDuplicateServiceAccountFirstFileWins(t *testing.T) {
	p, _ := ownPool(t)
	credsDir := p.cfg.CredentialsDir()
	writeSA := func(name string) {
		t.Helper()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		raw, err := json.Marshal(map[string]string{
			"type":         "service_account",
			"private_key":  string(pemBytes),
			"client_email": "dup@example.com",
			"token_uri":    "https://oauth2.googleapis.com/token",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(credsDir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Written in reverse order; sorted scan must still pick aaa.
	writeSA("bbb-sa.json")
	writeSA("aaa-sa.json")

	var logBuf bytes.Buffer
	oldOut := log.Writer()
	log.SetOutput(&logBuf)
	loadErr := p.Load(context.Background())
	log.SetOutput(oldOut)
	if !errors.Is(loadErr, ErrPoolLoadDegraded) {
		t.Fatalf("Load err = %v, want ErrPoolLoadDegraded (shadowed duplicate)", loadErr)
	}
	if emails := p.Emails(); len(emails) != 1 || emails[0] != "dup@example.com" {
		t.Fatalf("Emails = %v, want exactly [dup@example.com]", emails)
	}
	logs := logBuf.String()
	// Round 37: the log carries hash refs only, never the raw
	// email or filenames.
	if !strings.Contains(logs, "Duplicate service account "+logRef("dup@example.com")) ||
		!strings.Contains(logs, "keeping") {
		t.Errorf("duplicate warning lacks redacted refs:\n%s", logs)
	}
	if strings.Contains(logs, "dup@example.com") ||
		strings.Contains(logs, "aaa-sa.json") ||
		strings.Contains(logs, "bbb-sa.json") {
		t.Errorf("duplicate warning leaks raw email/filename:\n%s", logs)
	}
	// The kept file is the sorted-first one.
	wantKeep := "keeping " + safeKeyForLog("aaa-sa.json") + ", ignoring " + safeKeyForLog("bbb-sa.json")
	if !strings.Contains(logs, wantKeep) {
		t.Errorf("first file did not win (want %q):\n%s", wantKeep, logs)
	}
}

// L21: ReplaceTokensRaw rejects trailing garbage / a second JSON
// value after the store object and leaves the installed store
// untouched; trailing whitespace stays fine.
func TestReplaceTokensRawRejectsTrailingGarbage(t *testing.T) {
	p, tokensPath := ownPool(t)
	valid := []byte(`{"a@example.com":{"refresh_token":"refresh-a"}}` + "\n")
	if err := p.ReplaceTokensRaw(valid); err != nil {
		t.Fatalf("valid store with trailing newline rejected: %v", err)
	}
	before, err := os.ReadFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"a@example.com":{"refresh_token":"x"}} garbage`,
		`{"a@example.com":{"refresh_token":"x"}}{}`,
		`{"a@example.com":{"refresh_token":"x"}} {"b@example.com":{}}`,
		`{"a@example.com":{"refresh_token":"x"}} 42`,
	} {
		if err := p.ReplaceTokensRaw([]byte(bad)); err == nil {
			t.Errorf("ReplaceTokensRaw(%q) accepted trailing data", bad)
		}
		after, err := os.ReadFile(tokensPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Errorf("rejected replacement modified the store: %s", after)
		}
	}
	if got := p.ReadTokens()["a@example.com"].RefreshToken; got != "refresh-a" {
		t.Errorf("stored refresh = %q, want refresh-a", got)
	}
}

// Ancestry TOCTOU helper: IsWithinArchiveRootFresh bypasses a
// poisoned/stale node-metadata cache that the cached check trusts.
func TestIsWithinArchiveRootFreshBypassesStaleCache(t *testing.T) {
	p := guardTestPool(t)
	svc := fakeDriveSvc(t)
	ctx := context.Background()
	stamp := p.CaptureHealthStamp("a@example.com")

	// Poison the node cache: file1 supposedly has no parents
	// (outside the archive). The cached check believes it.
	nodeMetaSetGen(p, "a@example.com", "file1", nodeMeta{parents: []string{}, mime: "text/plain"}, nodeMetaGeneration(p))
	if p.IsWithinArchiveRoot(ctx, svc, "file1", stamp) {
		t.Fatal("cached check should trust the poisoned cache for this test setup")
	}
	// The fresh check re-reads every node from Drive.
	if !p.IsWithinArchiveRootFresh(ctx, svc, "file1", stamp) {
		t.Fatal("fresh ancestry check did not bypass the stale cache")
	}
	if v := p.CheckWithinArchiveRootFresh(ctx, svc, "file1", stamp); !v.Allowed || v.Trashed {
		t.Fatalf("fresh verdict = %+v, want allowed", v)
	}
}

// Round-2: health generation bumps unconditionally on grant
// identity change, even when no reconnect_required mark exists at
// swap time — a probe of the old grant failing after the swap must
// not stamp its mark onto the new grant.
func TestLoadBumpsHealthGenWithoutExistingMark(t *testing.T) {
	p, _ := ownPool(t)
	seed := func(refresh string) {
		t.Helper()
		if err := p.MutateTokens(func(data map[string]TokenRecord) error {
			if refresh == "" {
				delete(data, "a@example.com")
			} else {
				data["a@example.com"] = TokenRecord{RefreshToken: refresh}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	seed("refresh-old")
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	oldStamp := p.CaptureHealthStamp("a@example.com")
	// No health mark exists when the token changes.
	seed("refresh-new")
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.markHealthStamp(oldStamp, HealthReconnectRequired, "old grant verdict")
	if status, _ := p.AccountHealth("a@example.com"); status == HealthReconnectRequired {
		t.Fatal("old-grant stamp marked the new grant reconnect_required")
	}
	// Account removal also bumps: a stamp from the removed
	// incarnation cannot mark a later re-added account.
	stamp2 := p.CaptureHealthStamp("a@example.com")
	seed("")
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	seed("refresh-new")
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.markHealthStamp(stamp2, HealthReconnectRequired, "removed incarnation verdict")
	if status, _ := p.AccountHealth("a@example.com"); status == HealthReconnectRequired {
		t.Fatal("removed-incarnation stamp marked the re-added account")
	}
}

// Round-2: completed-upload deductions survive quota invalidation
// via pending deductions, so a fresh probe that does not yet
// reflect the upload cannot re-advertise its bytes.
func TestPendingQuotaDeductionSurvivesInvalidation(t *testing.T) {
	p, _ := ownPool(t)
	p.quotaMu.Lock()
	p.quota["a@example.com"] = quotaEntry{
		val:     AccountQuota{Email: "a@example.com", Free: 1000, Usage: 0, Health: HealthOK},
		expires: time.Now().Add(time.Minute),
	}
	p.quotaMu.Unlock()
	p.AdjustQuotaAfterUpload("a@example.com", 400)
	p.InvalidateQuota("a@example.com")
	// Fresh probe still reports pre-upload free space.
	got := p.storeQuotaGen("a@example.com",
		AccountQuota{Email: "a@example.com", Free: 1000, Usage: 0, Health: HealthOK},
		p.quotaGenerationFor("a@example.com"))
	if got.Free != 600 || got.Usage != 400 {
		t.Fatalf("probe after invalidation = free %d usage %d, want 600/400", got.Free, got.Usage)
	}
}
