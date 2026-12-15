package drive

import (
	"context"
	"testing"
	"time"

	gdrive "google.golang.org/api/drive/v3"
)

// Round 4 #2: health stamp + client are captured atomically.
// Stamped acquisition holds mu.RLock across selection+capture, and
// ClearHealth/ClearAllHealth/client swaps take mu.Lock, so neither
// a swap nor a clear can land between the two and pair an old
// client with a fresh grant's stamp.
func TestStampedAcquisitionAtomicVsClearAndSwap(t *testing.T) {
	p := guardTestPool(t)
	oldSvc := &gdrive.Service{}
	newSvc := &gdrive.Service{}
	p.SetClient("a@example.com", oldSvc)
	_, stampBefore := p.ClientByEmailStamped("a@example.com")

	// While a swap/clear holds mu.Lock, stamped acquisition must
	// block rather than snapshot the client and capture the stamp
	// on opposite sides of the change.
	p.mu.Lock()
	type result struct {
		svc   *gdrive.Service
		stamp HealthStamp
	}
	acquired := make(chan result, 1)
	go func() {
		svc, stamp := p.ClientByEmailStamped("a@example.com")
		acquired <- result{svc, stamp}
	}()
	select {
	case r := <-acquired:
		p.mu.Unlock()
		t.Fatalf("stamped acquisition completed during swap/clear: %+v", r)
	case <-time.After(100 * time.Millisecond):
	}
	// Simulate the atomic swap+clear landing under mu.Lock, then
	// release: the acquisition must see the NEW client paired with
	// the NEW (post-clear) stamp, never a mix.
	p.clients["a@example.com"] = newSvc
	p.healthMu.Lock()
	if p.healthGen == nil {
		p.healthGen = map[string]uint64{}
	}
	p.healthGen["a@example.com"]++
	p.healthMu.Unlock()
	p.mu.Unlock()
	select {
	case r := <-acquired:
		if r.svc != newSvc {
			t.Fatal("acquisition after swap returned the old client")
		}
		if r.stamp.gen != stampBefore.gen+1 {
			t.Fatalf("stamp gen = %d, want post-clear %d paired with new client",
				r.stamp.gen, stampBefore.gen+1)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stamped acquisition never completed after swap/clear")
	}

	// ClearHealth and ClearAllHealth must block while a stamped
	// acquisition's mu.RLock is held (i.e. they take mu.Lock, not
	// just healthMu).
	for _, clear := range []func(){
		func() { p.ClearHealth("a@example.com") },
		func() { p.ClearAllHealth() },
	} {
		p.mu.RLock()
		done := make(chan struct{})
		go func() {
			clear()
			close(done)
		}()
		select {
		case <-done:
			p.mu.RUnlock()
			t.Fatal("health clear completed during stamped acquisition window")
		case <-time.After(100 * time.Millisecond):
		}
		p.mu.RUnlock()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("health clear never completed")
		}
	}

	// PrimaryClientStamped and snapshot take the same atomic path:
	// both block under mu.Lock and return consistent pairs after.
	p.mu.Lock()
	primaryDone := make(chan HealthStamp, 1)
	go func() {
		_, stamp, err := p.PrimaryClientStamped()
		if err != nil {
			primaryDone <- HealthStamp{Email: "error:" + err.Error()}
			return
		}
		primaryDone <- stamp
	}()
	snapDone := make(chan poolSnapshot, 1)
	go func() { snapDone <- p.snapshot() }()
	select {
	case <-primaryDone:
		p.mu.Unlock()
		t.Fatal("PrimaryClientStamped completed during swap/clear")
	case <-snapDone:
		p.mu.Unlock()
		t.Fatal("snapshot completed during swap/clear")
	case <-time.After(100 * time.Millisecond):
	}
	p.mu.Unlock()
	select {
	case stamp := <-primaryDone:
		if stamp.Email != "a@example.com" {
			t.Fatalf("primary stamp email = %q", stamp.Email)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PrimaryClientStamped never completed")
	}
	select {
	case snap := <-snapDone:
		if snap.clients["a@example.com"] != newSvc ||
			snap.stamps["a@example.com"].Email != "a@example.com" {
			t.Fatalf("snapshot pair inconsistent: %+v", snap.stamps)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("snapshot never completed")
	}
}

// Round 4 #11: a service-account-only account (pooled, not in the
// OAuth set) is removable in quota/status — the panel renders its
// Remove button from this flag — including on error rows.
func TestServiceAccountOnlyRemovableInQuota(t *testing.T) {
	p := guardTestPool(t)
	// SA-only: pooled client, oauthSet empty.
	p.SetClient("sa@example.com", fakeAboutSvc(t, 0))
	if p.OAuthEmailSet()["sa@example.com"] {
		t.Fatal("test setup: sa@example.com must not be an OAuth account")
	}
	if !p.ObservableRemovable()["sa@example.com"] {
		t.Fatal("SA-only account not in removable set")
	}
	got := p.StorageStatus(context.Background())
	if len(got) != 1 || got[0].Email != "sa@example.com" || !got[0].Removable {
		t.Fatalf("storage status = %+v, want SA-only row removable", got)
	}

	// Error row (client unavailable) stays removable too.
	p2 := guardTestPool(t)
	p2.SetClient("sa2@example.com", nil)
	got = p2.StorageStatus(context.Background())
	if len(got) != 1 || got[0].Health != HealthError || !got[0].Removable {
		t.Fatalf("error row = %+v, want removable error row", got)
	}
}
