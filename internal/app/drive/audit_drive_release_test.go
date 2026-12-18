package drive

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A Touch landing between the sweep's collection pass and its
// reclaim must save the reservation: the upload is actively
// progressing, and reclaiming would strip its quota mid-flight.
func TestSweepRecheckRespectsTouch(t *testing.T) {
	old := uploadReservationIdleTTL
	uploadReservationIdleTTL = time.Minute
	defer func() { uploadReservationIdleTTL = old }()

	p := reservationTestPool(100, time.Now().Add(time.Hour))
	r := p.NewUploadReservation("a@example.com")
	defer r.Release()
	if !r.Grow(context.Background(), 50) {
		t.Fatal("grow should fit")
	}
	// Idle past the TTL at collection time...
	r.mu.Lock()
	r.last = time.Now().Add(-2 * time.Minute)
	r.mu.Unlock()
	// ...but progress lands before the reclaim recheck.
	sweepBeforeRecheckHook = func() { r.Touch() }
	defer func() { sweepBeforeRecheckHook = nil }()
	p.SweepExpiredReservations()
	if got := p.reserved["a@example.com"]; got != 50 {
		t.Fatalf("reserved after Touch-raced sweep = %d, want 50 (Touch must win)", got)
	}
	r.mu.Lock()
	released := r.released
	r.mu.Unlock()
	if released {
		t.Fatal("reservation was released despite a Touch after collection")
	}
	// Without further progress the next sweep still reclaims it.
	sweepBeforeRecheckHook = nil
	r.mu.Lock()
	r.last = time.Now().Add(-2 * time.Minute)
	r.mu.Unlock()
	p.SweepExpiredReservations()
	if got := p.reserved["a@example.com"]; got != 0 {
		t.Fatalf("reserved after idle sweep = %d, want 0", got)
	}
}

// Two overlapping probes of one account share a quota generation;
// the older probe finishing last must not overwrite the newer
// probe's result.
func TestQuotaProbeSequenceStaleDoesNotOverwrite(t *testing.T) {
	p := reservationTestPool(0, time.Now().Add(-time.Minute))
	gen := p.quotaGenerationFor("a@example.com")
	older := p.beginQuotaProbe("a@example.com")
	newer := p.beginQuotaProbe("a@example.com")
	// Newer finishes first and stores.
	p.storeQuotaProbe("a@example.com",
		AccountQuota{Email: "a@example.com", Free: 900, Health: HealthOK}, gen, newer)
	// Older finishes last with a stale value: dropped.
	p.storeQuotaProbe("a@example.com",
		AccountQuota{Email: "a@example.com", Free: 100, Health: HealthOK}, gen, older)
	p.quotaMu.Lock()
	got := p.quota["a@example.com"].val.Free
	p.quotaMu.Unlock()
	if got != 900 {
		t.Fatalf("cached free = %d, want 900 (newer probe must win)", got)
	}
	// A probe for a different account is unaffected by this
	// account's sequence.
	other := p.beginQuotaProbe("b@example.com")
	p.storeQuotaProbe("b@example.com",
		AccountQuota{Email: "b@example.com", Free: 5, Health: HealthOK}, p.quotaGenerationFor("b@example.com"), other)
	p.quotaMu.Lock()
	gotOther := p.quota["b@example.com"].val.Free
	p.quotaMu.Unlock()
	if gotOther != 5 {
		t.Fatalf("other account cached free = %d, want 5", gotOther)
	}
}

// The ancestry walk is bounded by a node budget, not just depth:
// a wide multi-parent DAG must not expand without limit, and the
// descendant walk fails closed at the cap.
func TestAncestryWalkNodeCap(t *testing.T) {
	old := ancestryMaxNodes
	ancestryMaxNodes = 2
	defer func() { ancestryMaxNodes = old }()

	p := guardTestPool(t)
	svc := fakeDriveSvc(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	// file1 -> folder1 -> abc needs 3 expansions; cap 2 must
	// yield an uncertain (not allowed) verdict, not a hang or a
	// cached false.
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", stamp); v.Allowed {
		t.Fatalf("capped walk verdict = %+v, want not allowed", v)
	}
	ancestryMaxNodes = 1 // file1 expands, folder1 is beyond the budget
	if ok, err := p.IsDescendantOrSelf(context.Background(), svc, "abc", "file1", stamp); ok || !errors.Is(err, errAncestryTooLarge) {
		t.Fatalf("capped descendant walk: ok=%v err=%v, want errAncestryTooLarge", ok, err)
	}
	// With the real budget the same walks answer precisely.
	ancestryMaxNodes = old
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", stamp); !v.Allowed {
		t.Fatalf("uncapped walk verdict = %+v, want allowed", v)
	}
}

// A cancelled/expired context stops the walk even when every node
// is served from the metadata cache (cache hits never touch Drive,
// so the deadline must be checked explicitly per node).
func TestAncestryWalkRespectsContext(t *testing.T) {
	p := guardTestPool(t)
	svc := fakeDriveSvc(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	// Warm the node cache.
	if v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", stamp); !v.Allowed {
		t.Fatalf("warm-up verdict = %+v, want allowed", v)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v := p.CheckWithinArchiveRoot(ctx, svc, "file1", stamp); v.Allowed {
		t.Fatalf("cancelled walk verdict = %+v, want not allowed", v)
	}
	if ok, err := p.IsDescendantOrSelf(ctx, svc, "abc", "file1", stamp); ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled descendant walk: ok=%v err=%v, want context.Canceled", ok, err)
	}
}
