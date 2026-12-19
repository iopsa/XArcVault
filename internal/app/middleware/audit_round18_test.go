package middleware

import (
	"fmt"
	"testing"
	"time"
)

// Round 18: the limiter bucket map grew without bound within a
// window (distinct IPs are attacker-controlled; amortized GC
// only reclaims expired buckets). At the cap a new bucket first
// reclaims expired ones, then is denied without storing anything
// or evicting a live bucket; existing buckets keep working.
func TestLimiterBucketMapCap(t *testing.T) {
	l := NewLimiter(10, time.Minute, "slow down", false)
	l.maxBuckets = 2
	if _, ok := l.reserve("192.0.2.1"); !ok {
		t.Fatal("first bucket denied")
	}
	if _, ok := l.reserve("192.0.2.2"); !ok {
		t.Fatal("second bucket denied")
	}
	if _, ok := l.reserve("192.0.2.3"); ok {
		t.Error("new bucket admitted at the cap")
	}
	if l.allow("192.0.2.3", 1) {
		t.Error("allow admitted a new bucket at the cap")
	}
	if len(l.hits) != 2 {
		t.Errorf("bucket map = %d entries, want cap 2", len(l.hits))
	}
	// Existing buckets are unaffected by the cap.
	if _, ok := l.reserve("192.0.2.1"); !ok {
		t.Error("existing bucket denied at the cap")
	}
	if !l.allow("192.0.2.2", 1) {
		t.Error("allow denied an existing bucket at the cap")
	}
	// A flood of distinct IPs never grows the map past the cap.
	for i := 0; i < 100; i++ {
		l.reserve(fmt.Sprintf("198.51.100.%d", i))
	}
	if len(l.hits) != 2 {
		t.Errorf("after flood bucket map = %d entries, want 2", len(l.hits))
	}
}

// Round 18: expired buckets are evicted at the cap so a new
// client is admitted once the old ones lapse instead of being
// denied; the reclaim scan is throttled only when it freed
// nothing, so a flood while full of live buckets cannot force a
// full-map scan per request.
func TestLimiterBucketCapReclaimsExpired(t *testing.T) {
	l := NewLimiter(10, time.Minute, "slow down", false)
	l.maxBuckets = 2
	l.reserve("192.0.2.1")
	l.reserve("192.0.2.2")
	// Expire both buckets and drop the GC queue so only the
	// at-cap reclaim scan can free them.
	old := time.Now().Add(-2 * time.Minute)
	for k := range l.hits {
		l.hits[k] = &limiterBucket{hits: []limiterHit{{at: old, weight: 1}}, weight: 1}
	}
	l.gcQueue, l.gcHead = nil, 0
	if _, ok := l.reserve("192.0.2.3"); !ok {
		t.Error("new bucket denied after expired buckets should have been reclaimed")
	}
	// The reclaim scan evicts expired buckets only until a slot
	// frees (bounded work); the other expired bucket is left for
	// amortized GC. Map: 1 not-yet-evicted expired + the new bucket.
	if len(l.hits) != 2 {
		t.Errorf("bucket map = %d entries, want 2 after reclaim", len(l.hits))
	}

	// Throttle: a scan that freed NOTHING just ran (every bucket
	// was live), so the map is not rescanned until the interval
	// passes. A scan that freed buckets never throttles the next.
	l.reserve("192.0.2.4")
	for k := range l.hits {
		l.hits[k] = &limiterBucket{hits: []limiterHit{{at: old, weight: 1}}, weight: 1}
	}
	l.gcQueue, l.gcHead = nil, 0
	l.lastFullScan = time.Now()
	l.lastScanFreed = 0
	if _, ok := l.reserve("192.0.2.5"); ok {
		t.Error("new bucket admitted during the reclaim-scan throttle")
	}
	l.lastFullScan = time.Now().Add(-2 * limiterFullScanInterval)
	if _, ok := l.reserve("192.0.2.5"); !ok {
		t.Error("new bucket denied after the reclaim-scan throttle lapsed")
	}
}

// Round 18: rejected/emptied buckets do not occupy cap space —
// an over-weight first hit creates no bucket, and releasing the
// last slot deletes the bucket at once.
func TestLimiterEmptyBucketsFreed(t *testing.T) {
	l := NewLimiter(1, time.Minute, "slow down", false)
	l.maxBuckets = 1
	if _, ok := l.reserveWeighted("192.0.2.1", 5); ok {
		t.Fatal("over-weight hit admitted")
	}
	if len(l.hits) != 0 {
		t.Errorf("rejected hit left %d buckets, want 0", len(l.hits))
	}
	slot, ok := l.reserve("192.0.2.1")
	if !ok {
		t.Fatal("first bucket denied")
	}
	l.release("192.0.2.1", slot)
	if len(l.hits) != 0 {
		t.Errorf("released bucket lingered: %d entries, want 0", len(l.hits))
	}
	if _, ok := l.reserve("192.0.2.2"); !ok {
		t.Error("new bucket denied after the only bucket was freed")
	}
}
