package drive

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// Round14: IsDescendantOfFreshFunc — predicate form of
// IsDescendantOfAnyFresh with identical semantics (root stop,
// branch-error tolerance, depth-cap parent match, stale-stamp
// voiding) and O(depth) predicate calls, no ancestor set.
func TestRound14DescendantFreshFunc(t *testing.T) {
	hits := map[string]int{}
	svc := round13Svc(t, map[string][]string{
		"file1":   {"folder1"},
		"folder1": {"folder2"},
		"folder2": {"abc"}, // abc is the archive root (guardTestPool cfg)
		"abc":     {"above"},
		"above":   {"registeredAbove"},
		"file2":   {"good", "bad"},
		"good":    {"registered"},
		"file3":   {"plain", "bad"},
		"plain":   {"abc"},
		"cycA":    {"cycB"},
		"cycB":    {"cycA", "abc"},
	}, map[string]bool{"bad": true}, hits)
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	ctx := context.Background()

	calls := 0
	match := func(s string) bool {
		calls++
		return s == "folder2"
	}
	ok, err := p.IsDescendantOfFreshFunc(ctx, svc, "file1", stamp, match)
	if !ok || err != nil {
		t.Fatalf("predicate proof: ok=%v err=%v, want true/nil", ok, err)
	}
	// Chain file1 -> folder1 -> folder2: node+parent checks
	// only, never anything at/above the root.
	if calls > 4 {
		t.Fatalf("predicate calls = %d, want <= 4 (O(depth))", calls)
	}
	if hits["abc"] != 0 || hits["above"] != 0 {
		t.Fatalf("walk fetched at/above root: hits=%v", hits)
	}
	// Ancestor above the root is not proof.
	ok, err = p.IsDescendantOfFreshFunc(ctx, svc, "file1", stamp,
		func(s string) bool { return s == "registeredAbove" })
	if ok || err != nil {
		t.Fatalf("ancestor above root: ok=%v err=%v, want false/nil", ok, err)
	}
	// The root itself matches as a parent.
	ok, err = p.IsDescendantOfFreshFunc(ctx, svc, "file1", stamp,
		func(s string) bool { return s == "abc" })
	if !ok || err != nil {
		t.Fatalf("root match: ok=%v err=%v, want true/nil", ok, err)
	}
	// id itself matches without any fetch.
	ok, err = p.IsDescendantOfFreshFunc(ctx, svc, "folder1", stamp,
		func(s string) bool { return s == "folder1" })
	if !ok || err != nil {
		t.Fatalf("self match: ok=%v err=%v, want true/nil", ok, err)
	}
	// One failed branch does not abort the proof search;
	// without a proof it fails closed.
	ok, err = p.IsDescendantOfFreshFunc(ctx, svc, "file2", stamp,
		func(s string) bool { return s == "registered" })
	if !ok || err != nil {
		t.Fatalf("proof beside failed branch: ok=%v err=%v, want true/nil", ok, err)
	}
	ok, err = p.IsDescendantOfFreshFunc(ctx, svc, "file3", stamp,
		func(s string) bool { return s == "registered" })
	if ok || err == nil {
		t.Fatalf("no proof + failed branch: ok=%v err=%v, want false/error", ok, err)
	}
	// Parent cycle resolves instead of looping.
	ok, err = p.IsDescendantOfFreshFunc(ctx, svc, "cycA", stamp,
		func(s string) bool { return s == "registered" })
	if ok || err != nil {
		t.Fatalf("cycle: ok=%v err=%v, want false/nil", ok, err)
	}
	// Nil predicate matches nothing, like an empty set.
	ok, err = p.IsDescendantOfFreshFunc(ctx, svc, "file1", stamp, nil)
	if ok || err != nil {
		t.Fatalf("nil match: ok=%v err=%v, want false/nil", ok, err)
	}
	// Stale stamp voids the answer (fail closed).
	p.healthMu.Lock()
	p.healthEpoch++
	p.healthMu.Unlock()
	ok, err = p.IsDescendantOfFreshFunc(ctx, svc, "file1", stamp,
		func(s string) bool { return s == "folder2" })
	if ok || !errors.Is(err, errStaleHealthStamp) {
		t.Fatalf("stale stamp: ok=%v err=%v, want false/errStaleHealthStamp", ok, err)
	}
}

// Round14: a node first reached at the depth cap (unresolved)
// and then via a shallower path must be re-expanded there —
// the old depth-agnostic visited set skipped it and reported
// errAncestryTooDeep for a fully resolvable chain.
func TestRound14DescendantReexpandsShallower(t *testing.T) {
	build := func(midParent string) (map[string][]string, map[string]int) {
		nodes := map[string][]string{
			// Stack pops the LAST parent first: the deep
			// chain is explored before the shallow path.
			"file1":  {"s1", "d1"},
			"s1":     {"shared"},
			"shared": {"mid"},
			"mid":    {midParent},
		}
		// d1..d24 at depths 1..24, so shared lands exactly
		// at the depth cap via the deep chain.
		for i := 1; i < ancestryMaxDepth; i++ {
			nodes[fmt.Sprintf("d%d", i)] = []string{fmt.Sprintf("d%d", i+1)}
		}
		nodes[fmt.Sprintf("d%d", ancestryMaxDepth-1)] = []string{"shared"}
		return nodes, map[string]int{}
	}
	p := guardTestPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")
	match := func(s string) bool { return s == "registered" }

	// Proof variant: mid -> registered is only reachable by
	// re-expanding shared at depth 2.
	nodes, hits := build("registered")
	nodes["registered"] = []string{"abc"}
	svc := round13Svc(t, nodes, nil, hits)
	ok, err := p.IsDescendantOfFreshFunc(context.Background(), svc, "file1", stamp, match)
	if !ok || err != nil {
		t.Fatalf("shallower re-expansion proof: ok=%v err=%v, want true/nil", ok, err)
	}
	if hits["shared"] != 2 || hits["mid"] != 1 {
		t.Fatalf("hits shared=%d mid=%d, want 2/1 (capped + shallower re-expansion)", hits["shared"], hits["mid"])
	}
	// Same through the set API (shared core).
	ok, err = p.IsDescendantOfAnyFresh(context.Background(), svc, []string{"registered"}, "file1", stamp)
	if !ok || err != nil {
		t.Fatalf("set API shallower re-expansion: ok=%v err=%v, want true/nil", ok, err)
	}

	// Proven-negative variant: the shallower re-expansion
	// resolves shared -> mid -> root, clearing the capped
	// branch's unresolved entry.
	nodes, hits = build("abc")
	svc = round13Svc(t, nodes, nil, hits)
	ok, err = p.IsDescendantOfFreshFunc(context.Background(), svc, "file1", stamp, match)
	if ok || err != nil {
		t.Fatalf("shallower re-expansion negative: ok=%v err=%v, want false/nil", ok, err)
	}
	if hits["shared"] != 2 {
		t.Fatalf("hits shared=%d, want 2", hits["shared"])
	}
}

// Round14: pruneHealthGenLocked's epoch bump must not orphan
// pooled accounts' health/backoff marks (whitewash guard and
// revoked backoff match marks by epoch), while non-pooled
// generations are pruned and outstanding stamps still fail
// closed.
func TestRound14PruneHealthGenKeepsPooledMarks(t *testing.T) {
	p := guardTestPool(t)
	p.healthGen = map[string]uint64{"a@example.com": 3}
	for i := 0; i < quotaProbeSeqMax+10; i++ {
		p.healthGen[fmt.Sprintf("gone%d@example.com", i)] = 1
	}
	p.health["a@example.com"] = accountHealth{
		status: HealthReconnectRequired, message: "dead", epoch: 0, gen: 3,
	}
	p.health["gone0@example.com"] = accountHealth{
		status: HealthReconnectRequired, epoch: 0, gen: 1,
	}
	p.revokedBackoff = map[string]revokedBackoffMark{
		"a@example.com":     {epoch: 0, gen: 3, until: time.Now().Add(time.Hour)},
		"gone0@example.com": {epoch: 0, gen: 1, until: time.Now().Add(time.Hour)},
	}
	oldStamp := p.CaptureHealthStamp("a@example.com")

	p.healthMu.Lock()
	p.pruneHealthGenLocked(func(email string) bool { return email == "a@example.com" })
	p.healthMu.Unlock()

	if len(p.healthGen) != 1 || p.healthGen["a@example.com"] != 3 {
		t.Fatalf("healthGen after prune = %v, want only pooled gen 3", p.healthGen)
	}
	if p.stampCurrent(oldStamp) {
		t.Fatal("pre-prune stamp still current, want invalidated by epoch bump")
	}
	stamp := p.CaptureHealthStamp("a@example.com")
	if !p.revokedBackoffActive(stamp) {
		t.Fatal("pooled revoked backoff orphaned by prune epoch bump")
	}
	// Whitewash guard still armed: an ok probe mark for the
	// same grant must not overwrite reconnect_required.
	p.markHealthStamp(stamp, HealthOK, "")
	if status, _ := p.AccountHealth("a@example.com"); status != HealthReconnectRequired {
		t.Fatalf("health after ok mark = %q, want sticky %q", status, HealthReconnectRequired)
	}
	// Non-pooled marks stay inert under the new epoch.
	goneStamp := p.CaptureHealthStamp("gone0@example.com")
	if p.revokedBackoffActive(goneStamp) {
		t.Fatal("non-pooled backoff re-stamped by prune, want inert")
	}
}

// Round14: trimCacheMap captures now once per trim and hands
// it to every expired check (no time.Now() per entry under
// the cache lock); under the cap expired is never consulted.
func TestRound14TrimCacheMapHoistsNow(t *testing.T) {
	const max = 100
	m := make(map[int]ancestryEntry, max+1)
	for i := 0; i <= max; i++ {
		m[i] = ancestryEntry{expires: time.Now().Add(time.Hour)}
	}
	m[0] = ancestryEntry{expires: time.Now().Add(-time.Hour)}
	var nows []time.Time
	trimCacheMap(m, max, func(e ancestryEntry, now time.Time) bool {
		nows = append(nows, now)
		return now.After(e.expires)
	})
	if len(nows) != max+1 {
		t.Fatalf("expired calls = %d, want %d (one per entry)", len(nows), max+1)
	}
	for _, now := range nows[1:] {
		if !now.Equal(nows[0]) {
			t.Fatalf("expired saw differing now values: %v vs %v", nows[0], now)
		}
	}
	if _, ok := m[0]; ok {
		t.Fatal("expired entry survived trim")
	}
	calls := 0
	trimCacheMap(m, max, func(e ancestryEntry, now time.Time) bool {
		calls++
		return true
	})
	if calls != 0 {
		t.Fatalf("expired calls under cap = %d, want 0", calls)
	}
}

// Round14: pending deductions apply from a running total —
// probes subtract O(1) instead of re-summing the whole list
// under quotaMu, expiry pruning subtracts each entry once,
// and the total saturates instead of overflowing.
func TestRound14PendingDeductionRunningTotal(t *testing.T) {
	p := guardTestPool(t)
	p.AdjustQuotaAfterUpload("a@example.com", 100)
	p.AdjustQuotaAfterUpload("a@example.com", 50)
	if list := p.pendingDeductions["a@example.com"]; len(list.entries) != 2 || list.total != 150 {
		t.Fatalf("pending list = %+v, want 2 entries total 150", list)
	}
	apply := func() AccountQuota {
		p.quotaMu.Lock()
		defer p.quotaMu.Unlock()
		return p.applyPendingDeductionsLocked("a@example.com", AccountQuota{Free: 1000})
	}
	if val := apply(); val.Free != 850 || val.Usage != 150 {
		t.Fatalf("apply = %+v, want Free 850 Usage 150", val)
	}
	// Applying again does not consume the total.
	if val := apply(); val.Free != 850 || val.Usage != 150 {
		t.Fatalf("second apply = %+v, want Free 850 Usage 150", val)
	}
	// Expire the first entry: prefix prune subtracts it once.
	p.quotaMu.Lock()
	list := p.pendingDeductions["a@example.com"]
	list.entries[0].expires = time.Now().Add(-time.Minute)
	p.pendingDeductions["a@example.com"] = list
	p.quotaMu.Unlock()
	if val := apply(); val.Free != 950 || val.Usage != 50 {
		t.Fatalf("apply after expiry = %+v, want Free 950 Usage 50", val)
	}
	if list := p.pendingDeductions["a@example.com"]; len(list.entries) != 1 || list.total != 50 {
		t.Fatalf("pending after expiry = %+v, want 1 entry total 50", list)
	}
	// Error rows (Free < 0) pass through untouched.
	p.quotaMu.Lock()
	val := p.applyPendingDeductionsLocked("a@example.com", AccountQuota{Free: -1})
	p.quotaMu.Unlock()
	if val.Free != -1 || val.Usage != 0 {
		t.Fatalf("error row apply = %+v, want untouched", val)
	}

	// Saturation: total caps at MaxInt64, Free floors at 0,
	// Usage caps instead of wrapping; pruning a saturated
	// list re-sums the kept entries exactly.
	const maxInt64 = 1<<63 - 1
	p.pendingDeductions["b@example.com"] = pendingDeductionList{
		entries: []pendingQuotaDeduction{
			{bytes: maxInt64 - 10, expires: time.Now().Add(-time.Minute)},
			{bytes: 7, expires: time.Now().Add(time.Hour)},
		},
		total: maxInt64, // saturated by earlier appends
	}
	p.quotaMu.Lock()
	val = p.applyPendingDeductionsLocked("b@example.com", AccountQuota{Free: 1000, Usage: 5})
	p.quotaMu.Unlock()
	if val.Free != 993 || val.Usage != 12 {
		t.Fatalf("saturated prune apply = %+v, want Free 993 Usage 12", val)
	}
	p.AdjustQuotaAfterUpload("c@example.com", maxInt64-10)
	p.AdjustQuotaAfterUpload("c@example.com", 100)
	if total := p.pendingDeductions["c@example.com"].total; total != maxInt64 {
		t.Fatalf("saturated total = %d, want %d", total, maxInt64)
	}
	p.quotaMu.Lock()
	val = p.applyPendingDeductionsLocked("c@example.com", AccountQuota{Free: 1000, Usage: 5})
	p.quotaMu.Unlock()
	if val.Free != 0 || val.Usage != maxInt64 {
		t.Fatalf("saturated apply = %+v, want Free 0 Usage MaxInt64", val)
	}

	// ClearCaches prunes expired prefixes and keeps totals
	// exact for the survivors.
	p.pendingDeductions["d@example.com"] = pendingDeductionList{
		entries: []pendingQuotaDeduction{
			{bytes: 40, expires: time.Now().Add(-time.Minute)},
			{bytes: 60, expires: time.Now().Add(time.Hour)},
		},
		total: 100,
	}
	p.ClearCaches()
	if list := p.pendingDeductions["d@example.com"]; len(list.entries) != 1 || list.total != 60 {
		t.Fatalf("pending after ClearCaches = %+v, want 1 entry total 60", list)
	}
}
