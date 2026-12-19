package drive

import "testing"

// Round 33 low: find cache verdicts are pool-scoped — one
// pool's cached-missing must not answer another pool.
func TestRound33FindCachePoolScoped(t *testing.T) {
	p1, _ := ownPool(t)
	p2, _ := ownPool(t)
	id := "round33-find-id"
	defer FindCacheDelete(id)
	findCacheMu.Lock()
	storeFindLockedPool(p1, id, nil, true)
	findCacheMu.Unlock()
	if _, hit := findCacheGetForPool(p2, id); hit {
		t.Fatal("other pool served p1's cached-missing verdict")
	}
	if _, hit := findCacheGetForPool(p1, id); !hit {
		t.Fatal("owning pool missed its cached verdict")
	}
}

// Round 33 low: MarkInArchive stores no positive ancestry
// verdict (it was write-only and could evict negatives).
func TestRound33MarkInArchiveStoresNothing(t *testing.T) {
	p, _ := ownPool(t)
	p.MarkInArchive("round33-node")
	p.ancestryMu.Lock()
	ok := len(p.ancestry) > 0
	p.ancestryMu.Unlock()
	if ok {
		t.Fatal("MarkInArchive stored a positive verdict")
	}
}

// Round 33 low: a swept reservation reports not-Live (so the
// staging fast path reclaims), and Grow re-registers it.
func TestRound33ReservationLiveAndReregister(t *testing.T) {
	p, _ := ownPool(t)
	r := p.NewUploadReservation("a@example.com")
	if !r.Live() {
		t.Fatal("fresh reservation not live")
	}
	// Simulate sweep: released + unregistered.
	r.mu.Lock()
	r.released = true
	r.mu.Unlock()
	unregisterReservation(r)
	if r.Live() {
		t.Fatal("swept reservation still live")
	}
	// Grow(0) with no bytes to reclaim re-registers under
	// sweep watch and reports live again.
	if !r.Grow(t.Context(), 0) {
		t.Fatal("Grow(0) reclaim failed")
	}
	if !r.Live() {
		t.Fatal("reclaimed reservation not live")
	}
	reservationRegistry.Lock()
	_, registered := reservationRegistry.live[p][r]
	reservationRegistry.Unlock()
	if !registered {
		t.Fatal("reclaimed reservation not re-registered for sweep")
	}
	r.Release()
	if r.Live() {
		t.Fatal("released reservation still live")
	}
}
