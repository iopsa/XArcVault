package drive

import (
	"testing"
	"time"
)

// Round 34 quota double-count: crediting a permanent delete
// against the cached row must leave pending upload
// deductions intact, so a later fresh probe (usage already
// reflecting the delete) subtracts the FULL pending amount
// -- the deleted bytes are advertised free exactly once.
func TestRound34CreditQuotaAfterDeleteNoDoubleCount(t *testing.T) {
	p, _ := ownPool(t)
	email := "a@example.com"
	exp := time.Now().Add(time.Minute)
	p.quotaMu.Lock()
	if p.quota == nil {
		p.quota = map[string]quotaEntry{}
	}
	// Cached row: limit 1000, usage 900 (includes 150 pending
	// upload bytes already deducted), free 100.
	p.quota[email] = quotaEntry{
		val:     AccountQuota{Email: email, Limit: 1000, ActualLimit: 1000, Usage: 900, Free: 100, Health: HealthOK},
		expires: exp,
	}
	if p.pendingDeductions == nil {
		p.pendingDeductions = map[string]pendingDeductionList{}
	}
	p.pendingDeductions[email] = pendingDeductionList{
		entries: []pendingQuotaDeduction{{bytes: 150, expires: exp}},
		total:   150,
	}
	p.quotaMu.Unlock()

	snap := p.SnapshotQuotaForDelete(email)
	if !p.CreditQuotaAfterDeleteSnapshot(email, 120, snap) {
		t.Fatal("credit against usable cached row failed")
	}
	p.quotaMu.Lock()
	row := p.quota[email].val
	pending := p.pendingDeductions[email].total
	p.quotaMu.Unlock()
	if row.Free != 220 || row.Usage != 780 {
		t.Fatalf("after credit: free=%d usage=%d, want 220/780", row.Free, row.Usage)
	}
	if pending != 150 {
		t.Fatalf("pending = %d, want intact 150", pending)
	}

	// Fresh probe after the delete: Google usage 630 (900 -
	// 120 deleted - 150 upload now reflected... the probe
	// reflects the delete; pending must still subtract in
	// full). Simulated probe free 370 -> applyPending must
	// yield 220, the same as the credited cache. The old
	// cancel+invalidate scheme yielded 370-30=340.
	p.quotaMu.Lock()
	probed := p.applyPendingDeductionsLocked(email,
		AccountQuota{Email: email, Limit: 1000, ActualLimit: 1000, Usage: 630, Free: 370, Health: HealthOK})
	p.quotaMu.Unlock()
	if probed.Free != 220 {
		t.Fatalf("fresh probe free = %d, want 220 (no double count)", probed.Free)
	}

	// No usable cached row -> false (caller invalidates).
	if p.CreditQuotaAfterDeleteSnapshot("nobody@example.com", 10,
		p.SnapshotQuotaForDelete("nobody@example.com")) {
		t.Fatal("credit without cached row reported success")
	}
	if p.CreditQuotaAfterDeleteSnapshot(email, 0, snap) ||
		p.CreditQuotaAfterDeleteSnapshot("", 10, QuotaDeleteSnapshot{}) {
		t.Fatal("no-op credit reported success")
	}
	// Expired row -> false.
	p.quotaMu.Lock()
	hit := p.quota[email]
	hit.expires = time.Now().Add(-time.Second)
	p.quota[email] = hit
	p.quotaMu.Unlock()
	if p.CreditQuotaAfterDeleteSnapshot(email, 10,
		p.SnapshotQuotaForDelete(email)) {
		t.Fatal("credit against expired row reported success")
	}
}

// Round 34 low: sweep forgotten-unregister racing a Grow
// reclaim must not remove the live registry entry (leaked
// reservation outside sweep watch).
func TestRound34SweepForgottenVsGrowRace(t *testing.T) {
	p, _ := ownPool(t)
	email := "a@example.com"
	// Quota row so Grow can re-claim bytes.
	p.quotaMu.Lock()
	if p.quota == nil {
		p.quota = map[string]quotaEntry{}
	}
	p.quota[email] = quotaEntry{
		val:     AccountQuota{Email: email, Limit: 10000, ActualLimit: 10000, Usage: 0, Free: 10000, Health: HealthOK},
		expires: time.Now().Add(time.Minute),
	}
	p.quotaMu.Unlock()

	r := p.NewUploadReservation(email)
	if !r.Grow(t.Context(), 500) {
		t.Fatal("initial Grow failed")
	}
	// Simulate idle sweep reclaim: released, bytes returned,
	// last activity long ago, still registered.
	r.mu.Lock()
	r.released = true
	r.last = time.Now().Add(-2 * uploadReservationIdleTTL)
	r.mu.Unlock()
	p.quotaMu.Lock()
	delete(p.reserved, email)
	p.quotaMu.Unlock()

	// During the sweep (after collection, before the
	// forgotten unregister), Grow reclaims the reservation.
	sweepBeforeRecheckHook = func() {
		sweepBeforeRecheckHook = nil
		if !r.Grow(t.Context(), 0) {
			t.Error("Grow reclaim during sweep failed")
		}
	}
	defer func() { sweepBeforeRecheckHook = nil }()
	p.SweepExpiredReservations()

	if !r.Live() {
		t.Fatal("reclaimed reservation not live after sweep")
	}
	reservationRegistry.Lock()
	_, registered := reservationRegistry.live[p][r]
	reservationRegistry.Unlock()
	if !registered {
		t.Fatal("sweep unregistered the reclaimed live reservation (leak)")
	}
	p.quotaMu.Lock()
	reserved := p.reserved[email]
	p.quotaMu.Unlock()
	if reserved != 500 {
		t.Fatalf("reserved = %d, want 500 re-claimed", reserved)
	}
	r.Release()
}

// Round 34 low: a captured stamp with epoch==gen==0 (first
// grant) pins its quota row; an email-only stamp does not.
func TestRound34QuotaStampZeroCaptured(t *testing.T) {
	p, _ := ownPool(t)
	email := "a@example.com"
	stamp := p.CaptureHealthStamp(email)
	if !stamp.captured {
		t.Fatal("CaptureHealthStamp did not mark captured")
	}
	gen := p.quotaGenerationFor(email)
	seq := p.beginQuotaProbe(email)
	p.storeQuotaProbeStamp(stamp,
		AccountQuota{Email: email, Limit: 100, ActualLimit: 100, Usage: 10, Free: 90, Health: HealthOK},
		gen, seq, true)
	p.quotaMu.Lock()
	hit, ok := p.quota[email]
	p.quotaMu.Unlock()
	if !ok || !hit.stamped {
		t.Fatalf("captured zero stamp row stamped=%v ok=%v, want pinned", hit.stamped, ok)
	}
}
