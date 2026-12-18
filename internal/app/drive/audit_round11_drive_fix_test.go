package drive

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

// Round11 M5: primaryDefinitive is monotonic. A healthy
// primary's definitive 404 must not overwrite the
// not-definitive verdict from a skipped revoked-backoff rest
// account: the miss is not proven (that account was never
// asked), so it must not be negative-cached.
func TestRound11FindFileSkippedRestNotDefinitive(t *testing.T) {
	ClearFindCache()
	t.Cleanup(ClearFindCache)
	p, _ := round6Pool(t, `,"primary_download_account":"a@example.com"`)
	var countsA, countsB, countsC sync.Map
	// Primary a and rest c answer definitive 404; revoked b
	// could serve the file but is inside its backoff.
	p.SetClient("a@example.com", round6NodeSvc(t, map[string]map[string]interface{}{}, nil, &countsA))
	p.SetClient("b@example.com", round6NodeSvc(t, map[string]map[string]interface{}{
		"file404": {"name": "file404", "parents": []string{"abc"}, "trashed": false, "mimeType": "text/plain"},
	}, nil, &countsB))
	p.SetClient("c@example.com", round6NodeSvc(t, map[string]map[string]interface{}{}, nil, &countsC))
	p.HandleAuthError(p.CaptureHealthStamp("b@example.com"),
		errors.New("oauth2: cannot fetch token: invalid_grant"))

	for i := 1; i <= 2; i++ {
		if found := p.FindFile(context.Background(), "file404"); found != nil {
			t.Fatalf("lookup %d found = %+v, want nil (b skipped, a/c 404)", i, found)
		}
		if n := round6Count(&countsA, "file404"); n != int64(i) {
			t.Fatalf("lookup %d: primary probed %d times, want %d (miss must not be negative-cached)", i, n, i)
		}
		if n := round6Count(&countsC, "file404"); n != int64(i) {
			t.Fatalf("lookup %d: rest c probed %d times, want %d (miss must not be negative-cached)", i, n, i)
		}
	}
	if n := round6Count(&countsB, "file404"); n != 0 {
		t.Fatalf("revoked-backoff account probed %d times, want 0", n)
	}
}

// Round11 M6: a reconnect-required primary is excluded from
// FindFile only while its revoked rescan backoff is active.
// After expiry it enters the parallel scan last, so a grant
// fixed outside the reconnect flow is re-probed (and the
// backoff-window miss was not negative-cached).
func TestRound11FindFilePrimaryBackoffExpiry(t *testing.T) {
	ClearFindCache()
	t.Cleanup(ClearFindCache)
	p, _ := round6Pool(t, `,"primary_download_account":"a@example.com"`)
	var countsA, countsB sync.Map
	p.SetClient("a@example.com", round6NodeSvc(t, map[string]map[string]interface{}{
		"file1": {"name": "file1", "parents": []string{"abc"}, "trashed": false, "mimeType": "text/plain"},
	}, nil, &countsA))
	p.SetClient("b@example.com", round6NodeSvc(t, map[string]map[string]interface{}{}, nil, &countsB))
	stamp := p.CaptureHealthStamp("a@example.com")
	p.HandleAuthError(stamp, errors.New("oauth2: cannot fetch token: invalid_grant"))
	if !p.revokedBackoffActive(stamp) {
		t.Fatal("revoked backoff not active after HandleAuthError")
	}

	if found := p.FindFile(context.Background(), "file1"); found != nil {
		t.Fatalf("FindFile during primary backoff = %+v, want nil (primary excluded, b 404)", found)
	}
	if n := round6Count(&countsA, "file1"); n != 0 {
		t.Fatalf("primary probed %d times during backoff, want 0", n)
	}

	// Expire the window: the primary must be probed again
	// (parallel scan last) without needing a cache clear —
	// the excluded-primary miss was never negative-cached.
	p.healthMu.Lock()
	mark := p.revokedBackoff["a@example.com"]
	mark.until = time.Now().Add(-time.Second)
	p.revokedBackoff["a@example.com"] = mark
	p.healthMu.Unlock()
	if status, _ := p.AccountHealth("a@example.com"); status != HealthReconnectRequired {
		t.Fatalf("health = %s, want still reconnect_required after backoff expiry", status)
	}
	found := p.FindFile(context.Background(), "file1")
	if found == nil || found.Email != "a@example.com" {
		t.Fatalf("FindFile after backoff expiry = %+v, want hit via re-probed primary", found)
	}
	if n := round6Count(&countsA, "file1"); n != 1 {
		t.Fatalf("primary probed %d times after expiry, want 1", n)
	}
}

// Round11 low: acquireSlot must not hand out a slot to an
// already-cancelled caller (free slot + done ctx makes select
// pick randomly): no detached work may spawn for it, and the
// slot must not leak.
func TestRound11AcquireSlotCancelledCtx(t *testing.T) {
	sem := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 20; i++ {
		if release, ok := acquireSlot(ctx, sem); ok {
			release()
			t.Fatal("acquireSlot handed a slot to a cancelled caller")
		}
		if len(sem) != 0 {
			t.Fatal("acquireSlot leaked the slot on cancellation")
		}
	}
	release, ok := acquireSlot(context.Background(), sem)
	if !ok {
		t.Fatal("acquireSlot refused a live caller after cancellations")
	}
	release()
}

// Round11 low: quotaAcctGen values are never reused. Trimming
// an account's entry and bumping it again must not reissue
// the value an in-flight probe snapshotted before the trim
// (ABA), or that stale probe's store would land.
func TestRound11QuotaAcctGenNoABA(t *testing.T) {
	p := guardTestPool(t)
	p.quotaMu.Lock()
	p.bumpQuotaAcctGenLocked("a@example.com")
	p.quotaMu.Unlock()
	gen := p.quotaGenerationFor("a@example.com")

	// Simulate trimMapSample evicting the entry, then a fresh
	// invalidation bumping the account again.
	p.quotaMu.Lock()
	delete(p.quotaAcctGen, "a@example.com")
	p.bumpQuotaAcctGenLocked("a@example.com")
	p.quotaMu.Unlock()
	if got := p.quotaGenerationFor("a@example.com"); got.acct == gen.acct {
		t.Fatalf("quotaAcctGen reused value %d after trim+rebump (ABA)", gen.acct)
	}
	p.storeQuotaGen("a@example.com",
		AccountQuota{Email: "a@example.com", Free: 1, Health: HealthOK}, gen)
	p.quotaMu.Lock()
	_, cached := p.quota["a@example.com"]
	p.quotaMu.Unlock()
	if cached {
		t.Fatal("stale pre-trim probe store landed after trim+rebump")
	}
}

// Round11 low: ReloadThrottled bounds the caller's wait by
// ctx even while the load itself is stuck; the load continues
// detached, installs its snapshot, and throttling still
// suppresses the next caller.
func TestRound11ReloadThrottledCtxBoundedWait(t *testing.T) {
	p, tokensPath := ownPool(t)
	if err := os.WriteFile(tokensPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Hold loadMu so the detached Load blocks queueing for it.
	p.loadMu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan bool, 1)
	go func() { done <- p.ReloadThrottled(ctx) }()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("cancelled ReloadThrottled reported reload success")
		}
	case <-time.After(2 * time.Second):
		p.loadMu.Unlock()
		t.Fatal("ReloadThrottled blocked past caller cancellation behind stuck Load")
	}
	// Let the detached load finish; it must still install and
	// arm the success cooldown (next caller suppressed, pool
	// clean) instead of the cancellation poisoning throttling.
	p.loadMu.Unlock()
	if p.ReloadThrottled(context.Background()) {
		t.Fatal("repeat ReloadThrottled not suppressed by cooldown after detached load")
	}
	if p.ReloadDirty() {
		t.Fatal("detached load did not install a clean snapshot")
	}
}

// Round11: CheckWithinArchiveRootAllowTrashedFresh re-reads
// every node (fresh walk) while still allowing trashed
// nodes/ancestors: a file moved out of the archive after a
// cached allow-trashed verdict is caught, where the cached
// node parents would still allow it.
func TestRound11AllowTrashedFresh(t *testing.T) {
	p := guardTestPool(t)
	nodes := map[string]map[string]interface{}{
		"abc":         {"parents": []string{}, "trashed": false, "mimeType": FolderMimeType},
		"trashFolder": {"parents": []string{"abc"}, "trashed": true, "mimeType": FolderMimeType},
		"file2":       {"parents": []string{"trashFolder"}, "trashed": false, "mimeType": "text/plain"},
		"outside":     {"parents": []string{}, "trashed": false, "mimeType": FolderMimeType},
	}
	var counts sync.Map
	svc := round6NodeSvc(t, nodes, nil, &counts)
	stamp := p.CaptureHealthStamp("a@example.com")
	ctx := context.Background()

	if v := p.CheckWithinArchiveRootAllowTrashedFresh(ctx, svc, "file2", stamp); !v.Allowed {
		t.Fatalf("fresh allow-trashed verdict = %+v, want allowed (trashed ancestor)", v)
	}
	before := round6Count(&counts, "file2")

	// Move the file out of the archive; the node cache still
	// holds the old parents, so only a fresh walk sees this.
	nodes["file2"] = map[string]interface{}{
		"parents": []string{"outside"}, "trashed": false, "mimeType": "text/plain",
	}
	if v := p.CheckWithinArchiveRootAllowTrashedFresh(ctx, svc, "file2", stamp); v.Allowed || v.Uncertain {
		t.Fatalf("fresh allow-trashed verdict after move-out = %+v, want certain not-allowed", v)
	}
	if round6Count(&counts, "file2") <= before {
		t.Fatal("fresh allow-trashed check did not re-read the node from Drive")
	}
}
