package drive

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
)

// M1: an ancestry walk that cannot prove membership (node budget,
// cancelled ctx, Drive error) reports Uncertain, so handlers
// answer 503 instead of a misleading 403. A certain outside
// verdict and an allowed verdict are not uncertain.
func TestAncestryUncertainPopulated(t *testing.T) {
	p := guardTestPool(t)
	svc := fakeDriveSvc(t)
	stamp := p.CaptureHealthStamp("a@example.com")

	old := ancestryMaxNodes
	ancestryMaxNodes = 2
	v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", stamp)
	ancestryMaxNodes = old
	if v.Allowed || !v.Uncertain {
		t.Fatalf("budget-capped verdict = %+v, want uncertain not-allowed", v)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v := p.CheckWithinArchiveRoot(ctx, svc, "file1", stamp); v.Allowed || !v.Uncertain {
		t.Fatalf("cancelled verdict = %+v, want uncertain", v)
	}

	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", stamp); !v.Allowed || v.Uncertain {
		t.Fatalf("allowed verdict = %+v, want allowed certain", v)
	}
	// Unknown node: Drive 404 on the walk is unproven, not outside.
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "nope1", stamp); v.Allowed || !v.Uncertain {
		t.Fatalf("missing-node verdict = %+v, want uncertain", v)
	}
}

// H2: journal-pending gates the token store itself — explicit
// mutations fail, rotation does not persist (in-memory only), and
// reseal migration skips instead of rewriting.
func TestJournalPendingGatesTokenStore(t *testing.T) {
	p, tokensPath := ownPool(t)
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["a@example.com"] = TokenRecord{RefreshToken: "refresh-1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	p.cfg.MarkJournalPending()

	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["b@example.com"] = TokenRecord{RefreshToken: "refresh-2"}
		return nil
	}); !errors.Is(err, config.ErrJournalPending) {
		t.Fatalf("MutateTokens while pending: err = %v, want ErrJournalPending", err)
	}
	if err := p.ReplaceTokensRaw([]byte("{}")); !errors.Is(err, config.ErrJournalPending) {
		t.Fatalf("ReplaceTokensRaw while pending: err = %v", err)
	}
	if err := p.RemoveTokensFile(); !errors.Is(err, config.ErrJournalPending) {
		t.Fatalf("RemoveTokensFile while pending: err = %v", err)
	}
	// Round-6 M3: rotation while pending returns the journal
	// error (not false/nil) so the token source does not advance
	// its persisted marker and retries after the journal clears.
	applied, err := p.persistRotatedRefreshToken("a@example.com", "refresh-1", "refresh-rotated")
	if !errors.Is(err, config.ErrJournalPending) || applied {
		t.Fatalf("rotation while pending: applied=%v err=%v, want not applied, ErrJournalPending", applied, err)
	}
	if err := p.EnsureTokensEncrypted(); err != nil {
		t.Fatalf("EnsureTokensEncrypted while pending: %v", err)
	}
	after, err := os.ReadFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("token store changed while journal pending")
	}
}

// M4: a partially-undecryptable record's migratable fields are
// resealed bound, so ensureTokensEncrypted converges instead of
// rewriting the store on every Load.
func TestResealPartiallyUndecryptableConverges(t *testing.T) {
	p, tokensPath := ownPool(t)
	aead, err := p.tokenAEAD()
	if err != nil {
		t.Fatal(err)
	}
	// Refresh token in legacy unbound form (migratable); access
	// token sealed under a different key (undecryptable sibling).
	legacyRefresh, err := crypto.EncryptSecret(aead, "refresh-legacy")
	if err != nil {
		t.Fatal(err)
	}
	otherAEAD, err := crypto.NewSecretAEAD("other-key-0123456789abcdef012345")
	if err != nil {
		t.Fatal(err)
	}
	deadAccess, err := crypto.EncryptSecretBound(otherAEAD, "access-dead", secretBinding("a@example.com", "token"))
	if err != nil {
		t.Fatal(err)
	}
	store := map[string]TokenRecord{
		"a@example.com": {Token: deadAccess, RefreshToken: legacyRefresh},
	}
	data, err := json.Marshal(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokensPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.EnsureTokensEncrypted(); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]TokenRecord
	if err := json.Unmarshal(first, &got); err != nil {
		t.Fatal(err)
	}
	rec := got["a@example.com"]
	if rec.Token != deadAccess {
		t.Fatal("undecryptable sibling was modified")
	}
	if secretFieldNeedsReseal(aead, "a@example.com", "refresh_token", rec.RefreshToken) {
		t.Fatal("migratable refresh token was not resealed bound")
	}
	if plain, err := decryptSecretField(aead, "a@example.com", "refresh_token", rec.RefreshToken); err != nil || plain != "refresh-legacy" {
		t.Fatalf("resealed refresh = %q, %v", plain, err)
	}
	// Second ensure is a no-op: byte-identical store.
	if err := p.EnsureTokensEncrypted(); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("ensureTokensEncrypted did not converge (rewrote store again)")
	}
}

// M5: a queued StorageStatus round superseded by invalidation
// abandons its queue slot instead of piling up behind probing
// rounds, and its waiters re-join a fresh round.
func TestStorageStatusQueuedRoundAbandons(t *testing.T) {
	p := guardTestPool(t)
	p.statusRoundSem = make(chan struct{}, maxStorageStatusRounds)
	// Occupy both probe slots.
	p.statusRoundSem <- struct{}{}
	p.statusRoundSem <- struct{}{}

	done := make(chan []AccountQuota, 1)
	go func() {
		rows, _ := p.StorageStatusStale(context.Background())
		done <- rows
	}()
	// Let the round queue, then invalidate: the queued round must
	// abandon (not wait for a slot), and the waiter re-joins.
	deadline := time.Now().Add(2 * time.Second)
	for {
		p.statusMu.Lock()
		queued := p.statusCall != nil
		p.statusMu.Unlock()
		if queued {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("round never queued")
		}
		time.Sleep(time.Millisecond)
	}
	p.invalidateStorageStatus()
	// Free the slots so the re-joined round can probe (empty pool).
	<-p.statusRoundSem
	<-p.statusRoundSem
	select {
	case rows := <-done:
		if rows == nil {
			t.Fatal("waiter got nil rows")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiter never returned after abandonment")
	}
}

// M6/M7: ReloadThrottled bypasses the success cooldown while the
// pool is dirty, and a cancelled waiter returns instead of
// blocking behind an in-flight reload.
func TestReloadThrottledDirtyBypassAndCtxWait(t *testing.T) {
	p, tokensPath := ownPool(t)
	if err := os.WriteFile(tokensPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.refreshMu.Lock()
	p.lastRefresh = time.Now() // success cooldown active
	p.refreshMu.Unlock()
	p.reloadDirty.Store(true)
	if !p.ReloadThrottled(context.Background()) {
		t.Fatal("dirty pool did not bypass success cooldown")
	}
	if p.ReloadDirty() {
		t.Fatal("dirty not cleared by successful reload")
	}

	// Occupy the reload slot; a cancelled waiter must return.
	p.refreshMu.Lock()
	sem := p.refreshSem
	p.refreshMu.Unlock()
	sem <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p.ReloadThrottled(ctx) {
		t.Fatal("cancelled waiter reported reload success")
	}
	<-sem
}

// Low: redundant quota invalidations coalesce; a fresh cached
// entry is still invalidated.
func TestInvalidateQuotaCoalesces(t *testing.T) {
	p := &Pool{quota: map[string]quotaEntry{
		"a@example.com": {val: AccountQuota{Email: "a@example.com", Free: 1}, expires: time.Now().Add(time.Minute)},
	}}
	p.InvalidateQuota("a@example.com")
	gen := p.quotaGenerationFor("a@example.com")
	p.InvalidateQuota("a@example.com")
	p.InvalidateQuota("a@example.com")
	if p.quotaGenerationFor("a@example.com") != gen {
		t.Fatal("redundant invalidations bumped generation")
	}
	// A re-probed (cached) entry invalidates normally again.
	p.quotaMu.Lock()
	p.quota["a@example.com"] = quotaEntry{val: AccountQuota{Email: "a@example.com", Free: 2}, expires: time.Now().Add(time.Minute)}
	p.quotaMu.Unlock()
	p.InvalidateQuota("a@example.com")
	if len(p.quota) != 0 {
		t.Fatal("cached entry not invalidated after coalesce window entry existed")
	}
}
