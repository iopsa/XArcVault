package drive

import (
	"context"
	"sort"
	"sync"
	"time"

	gdrive "google.golang.org/api/drive/v3"
)

// Size returns how many accounts are pooled.
func (p *Pool) Size() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.clients)
}

// Emails returns the pool emails in insertion order.
func (p *Pool) Emails() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]string, len(p.emails))
	copy(out, p.emails)
	return out
}

// OAuthEmailSet returns which pool emails are OAuth2 (removable) accounts.
func (p *Pool) OAuthEmailSet() map[string]bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make(map[string]bool, len(p.oauthSet))
	for k, v := range p.oauthSet {
		out[k] = v
	}
	return out
}

// ClientByEmail returns one pooled client.
func (p *Pool) ClientByEmail(email string) *gdrive.Service {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.clients[email]
}

// getPrimary returns the client for PRIMARY_DOWNLOAD_ACCOUNT or the first
// pooled client (mirrors getPrimaryClient()); error when the pool is empty.
func (p *Pool) getPrimary() (*gdrive.Service, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.clients) == 0 {
		return nil, ErrNoAccounts
	}
	healthy := func(email string) bool {
		status, _ := p.AccountHealth(email)
		return status != HealthReconnectRequired
	}
	if primary := p.cfg.PrimaryDownloadAccount(); primary != "" {
		if svc, ok := p.clients[primary]; ok && healthy(primary) {
			return svc, nil
		}
	}
	// First healthy account in insertion order (service accounts first);
	// a dead-grant account is only used when nothing else exists.
	for _, email := range p.emails {
		if healthy(email) {
			return p.clients[email], nil
		}
	}
	if len(p.emails) > 0 {
		return p.clients[p.emails[0]], nil
	}
	return nil, ErrNoAccounts
}

// PrimaryClient is the exported wrapper.
func (p *Pool) PrimaryClient() (*gdrive.Service, error) { return p.getPrimary() }

// orderedEmails returns pool emails, primary account first (the ordering used
// by findFileInPool in the original Node version).
func (p *Pool) orderedEmails() []string {
	emails := p.Emails()
	primary := p.cfg.PrimaryDownloadAccount()
	sort.SliceStable(emails, func(i, j int) bool {
		pi, pj := emails[i] == primary, emails[j] == primary
		if pi != pj {
			return pi // primary first
		}
		return false
	})
	return emails
}

// ReloadThrottled mirrors refreshDrivePoolThrottled() (60s cooldown).
func (p *Pool) ReloadThrottled(ctx context.Context) bool {
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()
	if time.Since(p.lastRefresh) < refreshCooldown {
		return false
	}
	p.lastRefresh = time.Now()
	if err := p.Load(ctx); err != nil {
		logErr("Failed to reload the Google Drive pool:", err)
	}
	return true
}

// --- upload reservations (strict, incremental, idle-expiring) ---
//
// ReserveUpload (quota.go) silently succeeds when the quota cache is empty
// or expired, which let chunked uploads (no Content-Length) bypass quota
// accounting entirely. UploadReservation is the strict path used by the
// upload handler: Grow re-probes quota when the cache is stale and fails
// closed when the account's free space cannot be proven, reservations grow
// incrementally as staging grows, and a reservation with no progress for
// uploadReservationIdleTTL is swept so an abandoned upload cannot pin quota
// forever. Registry state lives here because Pool.reserved (pool.go) only
// tracks per-account totals.

// uploadReservationIdleTTL bounds how long a reservation may sit without
// Grow/Touch progress before another reservation sweeps it. A var so tests
// can shrink it.
var uploadReservationIdleTTL = 5 * time.Minute

var reservationRegistry = struct {
	sync.Mutex
	live map[*UploadReservation]struct{}
}{live: map[*UploadReservation]struct{}{}}

// UploadReservation is one in-flight upload's claim on an account's free
// bytes. Always Release it (idempotent).
type UploadReservation struct {
	pool  *Pool
	email string

	mu       sync.Mutex
	bytes    int64 // bytes currently counted in pool.reserved for this upload
	last     time.Time
	released bool // released explicitly or swept after the idle TTL
}

// NewUploadReservation registers a zero-byte reservation for email and
// sweeps idle-expired reservations first.
func (p *Pool) NewUploadReservation(email string) *UploadReservation {
	p.SweepExpiredReservations()
	r := &UploadReservation{pool: p, email: email, last: time.Now()}
	reservationRegistry.Lock()
	reservationRegistry.live[r] = struct{}{}
	reservationRegistry.Unlock()
	return r
}

// Email returns the account this reservation claims against.
func (r *UploadReservation) Email() string { return r.email }

// Bytes returns the bytes currently reserved.
func (r *UploadReservation) Bytes() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bytes
}

// Touch records progress (staging write / Drive upload read) so the idle
// TTL only fires for genuinely stalled or abandoned uploads.
func (r *UploadReservation) Touch() {
	r.mu.Lock()
	if !r.released {
		r.last = time.Now()
	}
	r.mu.Unlock()
}

// Grow reserves delta more bytes. It fails closed: a missing/expired quota
// cache entry is re-probed via quotaFor, and if free space still cannot be
// proven (probe error, unknown account) Grow returns false instead of
// silently succeeding. If this reservation was swept while idle, Grow
// re-reserves the full amount (previous bytes + delta) or fails.
func (r *UploadReservation) Grow(ctx context.Context, delta int64) bool {
	if delta < 0 {
		return false
	}
	r.pool.SweepExpiredReservations()
	if err := r.pool.ensureFreshQuota(ctx, r.email); err != nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	need := delta
	if r.released {
		need += r.bytes // swept while idle: re-claim everything or nothing
	}
	if need == 0 {
		r.released = false
		r.last = time.Now()
		return true
	}
	r.pool.quotaMu.Lock()
	hit, ok := r.pool.quota[r.email]
	if !ok || !time.Now().Before(hit.expires) || hit.val.Free < 0 ||
		hit.val.Free-r.pool.reserved[r.email] < need {
		r.pool.quotaMu.Unlock()
		return false
	}
	r.pool.reserved[r.email] += need
	r.pool.quotaMu.Unlock()
	r.bytes += delta
	r.released = false
	r.last = time.Now()
	return true
}

// Release returns the reservation's bytes to the account. Idempotent, and a
// no-op if the idle sweep already reclaimed them.
func (r *UploadReservation) Release() {
	r.mu.Lock()
	bytes, released := r.bytes, r.released
	r.released = true
	r.mu.Unlock()
	reservationRegistry.Lock()
	delete(reservationRegistry.live, r)
	reservationRegistry.Unlock()
	if released || bytes <= 0 {
		return
	}
	r.pool.quotaMu.Lock()
	r.pool.reserved[r.email] -= bytes
	if r.pool.reserved[r.email] <= 0 {
		delete(r.pool.reserved, r.email)
	}
	r.pool.quotaMu.Unlock()
}

// SweepExpiredReservations reclaims reservations with no progress for
// uploadReservationIdleTTL. Called opportunistically by the upload path;
// there is no background goroutine to leak.
func (p *Pool) SweepExpiredReservations() {
	now := time.Now()
	var expired []*UploadReservation
	reservationRegistry.Lock()
	for r := range reservationRegistry.live {
		if r.pool != p {
			continue
		}
		r.mu.Lock()
		if !r.released && now.Sub(r.last) > uploadReservationIdleTTL {
			expired = append(expired, r)
		}
		r.mu.Unlock()
	}
	reservationRegistry.Unlock()
	for _, r := range expired {
		r.mu.Lock()
		bytes := r.bytes
		already := r.released
		r.released = true
		r.mu.Unlock()
		if already || bytes <= 0 {
			continue
		}
		p.quotaMu.Lock()
		p.reserved[r.email] -= bytes
		if p.reserved[r.email] <= 0 {
			delete(p.reserved, r.email)
		}
		p.quotaMu.Unlock()
	}
}

// ensureFreshQuota makes sure a non-expired quota entry exists for email,
// re-probing Google when the cache is empty/expired. An error means free
// space cannot be proven and reservation must fail closed.
func (p *Pool) ensureFreshQuota(ctx context.Context, email string) error {
	p.quotaMu.Lock()
	hit, ok := p.quota[email]
	p.quotaMu.Unlock()
	if ok && time.Now().Before(hit.expires) && hit.val.Free >= 0 {
		return nil
	}
	svc := p.ClientByEmail(email)
	if svc == nil {
		return ErrNoAccounts
	}
	val := p.quotaFor(ctx, email, svc)
	if val.Free < 0 {
		return ErrStorageFull
	}
	return nil
}

// BestUploadAccountExcluding is BestUploadAccount skipping excluded emails,
// so the upload handler can retry the next account when reserving on the
// best one fails (race with a parallel upload).
func (p *Pool) BestUploadAccountExcluding(ctx context.Context, exclude map[string]bool) (string, int64, error) {
	if p.Size() == 0 {
		return "", 0, ErrPoolEmpty
	}
	p.SweepExpiredReservations()
	emails := p.Emails()
	results := make([]AccountQuota, len(emails))
	var wg sync.WaitGroup
	sem := make(chan struct{}, parallelScanLimit)
	for i, email := range emails {
		if exclude[email] {
			continue
		}
		wg.Add(1)
		go func(i int, email string) {
			defer wg.Done()
			if !acquireScanSlot(ctx, sem) {
				return
			}
			defer func() { <-sem }()
			svc := p.ClientByEmail(email)
			if svc == nil {
				return
			}
			cctx, cancel := context.WithTimeout(ctx, lookupTimeout)
			defer cancel()
			results[i] = p.quotaFor(cctx, email, svc)
		}(i, email)
	}
	wg.Wait()

	p.quotaMu.Lock()
	reserved := make(map[string]int64, len(p.reserved))
	for k, v := range p.reserved {
		reserved[k] = v
	}
	p.quotaMu.Unlock()
	bestEmail, maxFree := chooseBestAccount(results, reserved, 0)
	if bestEmail == "" || maxFree <= 0 {
		return "", 0, ErrStorageFull
	}
	return bestEmail, maxFree, nil
}
