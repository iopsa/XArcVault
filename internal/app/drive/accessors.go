package drive

import (
	"context"
	"errors"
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

// OAuthEmailSet returns which pool emails are OAuth2 accounts.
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
	svc, _ := p.ClientByEmailStamped(email)
	return svc
}

// RemovableEmailSet returns which pool emails the panel may remove:
// every pooled account. DeleteAccount removes OAuth grants,
// service-account files, or both, so a service-account-only account
// is removable exactly like an OAuth one (it used to get no Remove
// button because only OAuth accounts were flagged removable).
func (p *Pool) RemovableEmailSet() map[string]bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make(map[string]bool, len(p.emails))
	for _, email := range p.emails {
		out[email] = true
	}
	return out
}

// ClientByEmailStamped returns one pooled client together with the
// HealthStamp captured at acquisition, for attributing any Drive
// error from this client to the grant that actually made the call
// (see HealthStamp). Client and stamp are captured in ONE critical
// section: mu.RLock is held across both, and every client swap
// (Load/SetClient) and health clear (ClearHealth/ClearAllHealth)
// takes mu.Lock, so neither can land between selection and stamp
// capture and pair an old client with a fresh grant's stamp.
func (p *Pool) ClientByEmailStamped(email string) (*gdrive.Service, HealthStamp) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.clients[email], p.CaptureHealthStamp(email)
}

// SetClient registers (or replaces) one pooled client. Production code
// builds the pool via Load; this seam exists so handler integration tests
// can pool a fake Drive service without credential files on disk.
func (p *Pool) SetClient(email string, svc *gdrive.Service) {
	p.mu.Lock()
	if p.clients == nil {
		p.clients = map[string]*gdrive.Service{}
	}
	if _, ok := p.clients[email]; !ok {
		p.emails = append(p.emails, email)
	}
	p.clients[email] = svc
	p.mu.Unlock()
	// Pool accounts changed: no in-flight StorageStatus round or
	// cached quota from the previous client set may be served.
	p.InvalidateQuota(email)
	p.invalidateStorageStatus()
}

// getPrimary returns the client (and its email) for
// PRIMARY_DOWNLOAD_ACCOUNT or the first pooled client (mirrors
// getPrimaryClient()); error when the pool is empty. The email is
// decided in the same critical section as the client, so the pair
// can never straddle a pool reload — callers must not re-derive the
// primary email at error time.
func (p *Pool) getPrimary() (*gdrive.Service, string, error) {
	svc, email, _, err := p.getPrimaryStamped()
	return svc, email, err
}

// getPrimaryStamped is getPrimary plus the HealthStamp, all decided
// in one mu.RLock critical section (see ClientByEmailStamped for why
// the stamp must not be captured after releasing mu).
func (p *Pool) getPrimaryStamped() (*gdrive.Service, string, HealthStamp, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.clients) == 0 {
		return nil, "", HealthStamp{}, ErrNoAccounts
	}
	healthy := func(email string) bool {
		status, _ := p.AccountHealth(email)
		return status != HealthReconnectRequired
	}
	if primary := p.cfg.PrimaryDownloadAccount(); primary != "" {
		if svc, ok := p.clients[primary]; ok && healthy(primary) {
			return svc, primary, p.CaptureHealthStamp(primary), nil
		}
	}
	// First healthy account in insertion order (service accounts first);
	// a dead-grant account is only used when nothing else exists.
	for _, email := range p.emails {
		if healthy(email) {
			return p.clients[email], email, p.CaptureHealthStamp(email), nil
		}
	}
	if len(p.emails) > 0 {
		return p.clients[p.emails[0]], p.emails[0], p.CaptureHealthStamp(p.emails[0]), nil
	}
	return nil, "", HealthStamp{}, ErrNoAccounts
}

// PrimaryClient is the exported wrapper.
func (p *Pool) PrimaryClient() (*gdrive.Service, error) {
	svc, _, err := p.getPrimary()
	return svc, err
}

// PrimaryClientStamped is PrimaryClient plus the HealthStamp
// captured at acquisition (see HealthStamp): the stamp's email is
// the account this client belongs to, decided atomically with the
// client selection.
func (p *Pool) PrimaryClientStamped() (*gdrive.Service, HealthStamp, error) {
	svc, _, stamp, err := p.getPrimaryStamped()
	return svc, stamp, err
}

// reloadFailCooldown throttles ReloadThrottled after a failed
// load: long enough to stop a lookup-miss stampede re-running a
// failing load back-to-back, far shorter than the success
// cooldown a failure used to burn (a transient load failure
// answered stale 404/503 for a full minute).
const reloadFailCooldown = 5 * time.Second

// reloadDegradedCooldown suppresses repeat throttled reloads
// after a degraded Load installed its snapshot: the snapshot is
// live (success-with-warning), and re-running a full Load on
// every lookup miss (the old 5s fail cooldown, dirty bypassing
// the success cooldown) thrashed caches and Google token
// refreshes for a failure that only an operator fix or a token
// mutation can clear. A token-store change bypasses it.
const reloadDegradedCooldown = refreshCooldown

// ReloadThrottled mirrors refreshDrivePoolThrottled() (60s
// cooldown after a SUCCESSFUL reload). It reports whether a
// reload actually installed a snapshot (clean or degraded), so
// callers only retry their lookup against a fresh snapshot.
// The caller's wait is bounded by ctx at every stage (slot
// queue and the load itself): on cancellation it reports
// false promptly, while a load already started continues
// detached (holding the slot, so throttling/cooldown state
// still lands exactly once) for the next caller.
func (p *Pool) ReloadThrottled(ctx context.Context) bool {
	// Caller already gone: do not queue for the slot, consult
	// the cooldown gates, or spawn a detached load nobody is
	// waiting for (it would also burn the success/fail
	// cooldown for the next caller).
	if ctx.Err() != nil {
		return false
	}
	// Cancellable wait for the reload slot: refreshMu held across
	// Load blocked queued callers past their own cancellation
	// (and each then ran its own Load). One slot, ctx-aware.
	p.refreshMu.Lock()
	if p.refreshSem == nil {
		p.refreshSem = make(chan struct{}, 1)
	}
	sem := p.refreshSem
	p.refreshMu.Unlock()
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	// Recheck after acquiring (free slot + done ctx selects
	// randomly): a cancelled caller must not spawn a detached
	// load or burn the cooldown.
	if ctx.Err() != nil {
		<-sem
		return false
	}
	// The slot is released by whichever path ends the call:
	// the gates below, or the detached load goroutine once
	// ownership transfers to it.
	release := func() { <-sem }

	p.refreshMu.Lock()
	lastRefresh, lastFail := p.lastRefresh, p.lastRefreshFail
	lastDegraded, degradedGen := p.lastDegradedRefresh, p.degradedStoreGen
	p.refreshMu.Unlock()
	// A degraded snapshot is installed and live: suppress repeat
	// loads for reloadDegradedCooldown unless the token store
	// changed since (connect/delete/rotation is the likely fix
	// and must not wait out the cooldown). The caller already
	// has the degraded snapshot to answer from, so a suppressed
	// repeat reports false like a success-cooldown suppression.
	if p.ReloadDirty() && !lastDegraded.IsZero() &&
		time.Since(lastDegraded) < reloadDegradedCooldown &&
		p.tokenStoreGen.Load() == degradedGen {
		release()
		return false
	}
	// A dirty pool (last Load failed, snapshot stale or empty)
	// bypasses the success cooldown: opportunistic retry on a
	// lookup miss is the recovery path, and the success that set
	// the cooldown predates the failure. The fail cooldown still
	// bounds retries of a persistently failing load.
	if !p.ReloadDirty() && time.Since(lastRefresh) < refreshCooldown {
		release()
		return false
	}
	if time.Since(lastFail) < reloadFailCooldown {
		release()
		return false
	}
	// The caller's deadline may have passed while queueing
	// for the slot or consulting the gates above: spawning
	// the detached load now would burn the cooldown for a
	// caller that can no longer use the result. The next
	// live caller re-runs the gates and loads then.
	if ctx.Err() != nil {
		release()
		return false
	}
	// Detached bounded load: once started, a caller disconnect
	// must not cancel the reload halfway and leave the pool
	// dirty/stale for everyone (and a cancelled load used to
	// poison the fail cooldown) — but the caller itself must
	// not wait out the load past its own cancellation either
	// (a stuck Load held the handler for the full 90s budget).
	// The load runs in its own goroutine holding the slot;
	// the caller selects on its result vs ctx.
	done := make(chan bool, 1)
	go func() {
		defer release()
		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
		err := p.Load(loadCtx)
		cancel()
		degraded := errors.Is(err, ErrPoolLoadDegraded)
		p.refreshMu.Lock()
		if err != nil && !degraded {
			p.lastRefreshFail = time.Now()
		} else {
			// Clean or degraded: a snapshot was installed. The
			// degraded repeat suppression lives in the gate above
			// (recordLoadOutcome stamped it during Load); the
			// success timestamp also stops a later clean state
			// from immediately re-loading.
			p.lastRefresh = time.Now()
			p.lastRefreshFail = time.Time{}
		}
		p.refreshMu.Unlock()
		if degraded {
			logErr("Reloaded the Google Drive pool with warnings (degraded snapshot installed):", err)
			done <- true
			return
		}
		if err != nil {
			logErr("Failed to reload the Google Drive pool:", err)
			done <- false
			return
		}
		done <- true
	}()
	select {
	case ok := <-done:
		return ok
	case <-ctx.Done():
		return false
	}
}

// --- upload reservations (strict, incremental, idle-expiring) ---
//
// A naive reservation silently succeeding when the quota cache is
// empty or expired let chunked uploads (no Content-Length) bypass
// quota accounting entirely. UploadReservation is the strict path used by the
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

// reservationRegistry tracks live reservations PER POOL:
// sweeping used to scan every pool's reservations (locking
// each one) on every Grow, so one pool's chunked upload paid
// O(all reservations) per staging chunk. lastSweep throttles
// opportunistic sweeps per pool (see
// sweepExpiredReservationsOpportunistic); both maps drop a
// pool's entry when its last reservation is released, so
// discarded pools are not retained.
var reservationRegistry = struct {
	sync.Mutex
	live      map[*Pool]map[*UploadReservation]struct{}
	lastSweep map[*Pool]time.Time
}{
	live:      map[*Pool]map[*UploadReservation]struct{}{},
	lastSweep: map[*Pool]time.Time{},
}

// registerReservation adds r to its pool's live set.
func registerReservation(r *UploadReservation) {
	reservationRegistry.Lock()
	set := reservationRegistry.live[r.pool]
	if set == nil {
		set = map[*UploadReservation]struct{}{}
		reservationRegistry.live[r.pool] = set
	}
	set[r] = struct{}{}
	reservationRegistry.Unlock()
}

// unregisterReservation removes r from its pool's live set,
// dropping the pool's registry entries when it empties.
func unregisterReservation(r *UploadReservation) {
	reservationRegistry.Lock()
	if set := reservationRegistry.live[r.pool]; set != nil {
		delete(set, r)
		if len(set) == 0 {
			delete(reservationRegistry.live, r.pool)
			delete(reservationRegistry.lastSweep, r.pool)
		}
	}
	reservationRegistry.Unlock()
}

// unregisterForgottenReservation drops r from the registry
// only if it is STILL forgotten at unregister time (round 34
// low): collection and unregister are separate critical
// sections, and a Grow reclaiming the reservation in between
// (refreshing last, re-registering, re-claiming bytes) must
// not have its live entry removed by the stale sweep --
// that leaked the reservation outside sweep watch forever.
// Lock order registry -> r.mu matches sweep collection.
func unregisterForgottenReservation(r *UploadReservation) {
	reservationRegistry.Lock()
	defer reservationRegistry.Unlock()
	r.mu.Lock()
	// done is terminal (Release already ran or is
	// running): unregister regardless of last activity.
	// released-but-not-done may still Grow back, so it
	// must also be idle (round 35 low).
	stillForgotten := r.pins == 0 &&
		(r.done || (r.released &&
			time.Since(r.last) > uploadReservationIdleTTL))
	r.mu.Unlock()
	if !stillForgotten {
		return
	}
	if set := reservationRegistry.live[r.pool]; set != nil {
		delete(set, r)
		if len(set) == 0 {
			delete(reservationRegistry.live, r.pool)
			delete(reservationRegistry.lastSweep, r.pool)
		}
	}
}

// UploadReservation is one in-flight upload's claim on an account's free
// bytes. Always Release it (idempotent).
type UploadReservation struct {
	pool  *Pool
	email string

	mu       sync.Mutex
	bytes    int64 // bytes currently counted in pool.reserved for this upload
	last     time.Time
	released bool // swept after the idle TTL (Grow may re-reserve)
	done     bool // explicitly Released: terminal, Grow must not resurrect
	pins     int  // >0 while the Drive leg runs: never idle-swept
}

// NewUploadReservation registers a zero-byte reservation for email and
// sweeps idle-expired reservations first.
func (p *Pool) NewUploadReservation(email string) *UploadReservation {
	p.sweepExpiredReservationsOpportunistic()
	r := &UploadReservation{pool: p, email: email, last: time.Now()}
	registerReservation(r)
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

// Live reports whether the reservation still holds its bytes
// (not idle-swept, not released). The upload staging fast path
// checks it (round 33 low): a reservation swept while staging
// trickled must be reclaimed via Grow/Ensure before more bytes
// are staged against quota another upload may have taken.
func (r *UploadReservation) Live() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.released && !r.done
}

// Touch records progress (staging write / Drive upload read) so the idle
// TTL only fires for genuinely stalled or abandoned uploads.
func (r *UploadReservation) Touch() {
	r.mu.Lock()
	// Round 35 low: refresh even when idle-swept
	// (released): staging progress on a swept reservation
	// is activity proof, and without it the forgotten-
	// sweep unregistered a reservation whose upload was
	// actively staging (Grow re-registers, but the window
	// leaked it outside sweep watch). Bytes are still
	// reclaimed until Grow re-reserves them.
	r.last = time.Now()
	r.mu.Unlock()
}

// Pin marks the reservation as actively in its Drive leg: the idle sweep
// must never reclaim it there, however long Google takes between chunk
// reads (the upload watchdog separately bounds a truly stalled leg).
// Returns the unpin function.
func (r *UploadReservation) Pin() func() {
	r.mu.Lock()
	r.pins++
	r.last = time.Now()
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		if r.pins > 0 {
			r.pins--
		}
		r.last = time.Now()
		r.mu.Unlock()
	}
}

// Ensure re-validates the reservation immediately before the Drive leg:
// if it was idle-swept while staging finished / the destination was
// re-checked, the full amount is re-reserved (or Ensure fails, and the
// upload must not proceed overcommitted). A live reservation is extended
// (touched) so the sweep clock restarts at the Drive leg.
func (r *UploadReservation) Ensure(ctx context.Context) bool {
	return r.Grow(ctx, 0)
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
	r.pool.sweepExpiredReservationsOpportunistic()
	// Refresh activity BEFORE re-registering (round 34 low):
	// the sweep's forgotten-unregister rechecks idleness
	// under the registry lock, and a Grow that registered
	// first but had not yet refreshed last could be
	// unregistered as "forgotten" between register and
	// reclaim -- its bytes then leaked outside sweep watch.
	r.mu.Lock()
	if r.done {
		r.mu.Unlock()
		return false
	}
	r.last = time.Now()
	r.mu.Unlock()
	// Re-register (round 33 low): the sweep unregisters
	// long-released reservations so a forgotten Release cannot
	// leak registry entries forever; a Grow that reclaims a
	// swept reservation must put it back under sweep watch.
	registerReservation(r)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return false
	}
	// Activity stamp up front: a sweep collecting while the
	// quota probe below runs unlocked must not reclaim a
	// reservation that is actively being grown.
	r.last = time.Now()
	need := delta
	if r.released {
		need += r.bytes // swept while idle: re-claim everything or nothing
	}
	if need > 0 {
		// Fresh quota proof is only required to claim new bytes; a
		// live reservation being extended (Ensure) already holds its
		// bytes and must not fail on a transient probe error.
		r.mu.Unlock()
		err := r.pool.ensureFreshQuota(ctx, r.email)
		r.mu.Lock()
		if err != nil || r.done {
			return false
		}
		// Recompute after the unlocked probe: a sweep may have landed.
		need = delta
		if r.released {
			need += r.bytes
		}
	}
	if need == 0 {
		r.released = false
		r.last = time.Now()
		return true
	}
	r.pool.quotaMu.Lock()
	hit, ok := r.pool.quota[r.email]
	// Recompute against the CURRENT cap: a cap lowered after
	// the probe must not let reservations claim bytes the new
	// cap forbids (the cached Free embeds the old cap).
	free := r.pool.quotaFreeCurrentCap(hit.val)
	if !ok || !time.Now().Before(hit.expires) || free < 0 ||
		free-r.pool.reserved[r.email] < need {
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
	r.done = true
	r.mu.Unlock()
	unregisterReservation(r)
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

// ReleaseAndAdjustQuota completes a successful upload atomically:
// the reservation's bytes are released and the cached quota is
// adjusted down by the uploaded bytes in the same quotaMu critical
// section. Adjusting while the reservation still counted would
// double-count the upload (cached Free already reduced, reserved
// still subtracted by account selection) until the handler returned;
// releasing first in a separate step would open a window where
// another upload reserves against pre-upload free space. Terminal
// like Release: idempotent, and Grow cannot resurrect it. An
// idle-swept reservation (bytes already reclaimed) only adjusts.
func (r *UploadReservation) ReleaseAndAdjustQuota(uploadedBytes int64) {
	r.mu.Lock()
	if r.done {
		r.mu.Unlock()
		return
	}
	reservedBytes, released := r.bytes, r.released
	r.released = true
	r.done = true
	r.mu.Unlock()
	unregisterReservation(r)
	r.pool.quotaMu.Lock()
	if !released && reservedBytes > 0 {
		r.pool.reserved[r.email] -= reservedBytes
		if r.pool.reserved[r.email] <= 0 {
			delete(r.pool.reserved, r.email)
		}
	}
	if uploadedBytes > 0 {
		r.pool.adjustQuotaAfterUploadLocked(r.email, uploadedBytes)
	}
	r.pool.quotaMu.Unlock()
	if uploadedBytes > 0 {
		// In-flight StorageStatus rows predate this upload.
		r.pool.markStorageStatusStale(r.email)
	}
}

// sweepBeforeRecheckHook, when set, runs between the sweep's
// collection pass and its per-reservation reclaim recheck. Test seam
// for the Touch-races-sweep interleaving; nil in production.
var sweepBeforeRecheckHook func()

// reservationSweepInterval throttles opportunistic sweeps
// when many reservations are live: Grow calls the sweep on
// every staging chunk, and scanning (and locking) every live
// reservation each time made a burst of uploads O(n^2) in
// lock traffic. The idle TTL is minutes, so reclaiming up
// to one interval late is immaterial; at or below
// reservationSweepSmall live reservations the scan is cheap
// and always runs, keeping reclaim prompt in the common
// case (and exact for explicit SweepExpiredReservations).
const (
	reservationSweepInterval = time.Second
	reservationSweepSmall    = 32
)

// sweepExpiredReservationsOpportunistic is the throttled
// sweep the upload hot paths (Grow, NewUploadReservation,
// account selection) call.
func (p *Pool) sweepExpiredReservationsOpportunistic() {
	p.sweepExpiredReservations(false)
}

// SweepExpiredReservations reclaims reservations with no progress for
// uploadReservationIdleTTL. Called opportunistically by the upload path;
// there is no background goroutine to leak. The exported form
// always sweeps (explicit callers/tests get exact reclaim);
// hot paths use the throttled opportunistic form.
func (p *Pool) SweepExpiredReservations() {
	p.sweepExpiredReservations(true)
}

func (p *Pool) sweepExpiredReservations(force bool) {
	now := time.Now()
	var expired []*UploadReservation
	var forgotten []*UploadReservation
	reservationRegistry.Lock()
	set := reservationRegistry.live[p]
	if !force && len(set) > reservationSweepSmall &&
		now.Sub(reservationRegistry.lastSweep[p]) < reservationSweepInterval {
		reservationRegistry.Unlock()
		return
	}
	reservationRegistry.lastSweep[p] = now
	for r := range set {
		r.mu.Lock()
		if !r.released && r.pins == 0 && now.Sub(r.last) > uploadReservationIdleTTL {
			expired = append(expired, r)
		} else if (r.done || r.released) && r.pins == 0 &&
			now.Sub(r.last) > uploadReservationIdleTTL {
			// Registry leak guard (round 33 low): a
			// reservation whose Release was never called
			// (handler bug/panic path) stayed registered
			// forever. Its bytes were already reclaimed
			// by the idle sweep (or never claimed); drop
			// the registry entry. A later Grow re-registers
			// before reclaiming, so this cannot strand a
			// live claim.
			forgotten = append(forgotten, r)
		}
		r.mu.Unlock()
	}
	reservationRegistry.Unlock()
	if sweepBeforeRecheckHook != nil {
		sweepBeforeRecheckHook()
	}
	for _, r := range forgotten {
		unregisterForgottenReservation(r)
	}
	for _, r := range expired {
		r.mu.Lock()
		bytes := r.bytes
		// Recheck EVERYTHING atomically under r.mu at reclaim time,
		// not just released/pins: a Touch (staging/Drive progress)
		// that landed after collection refreshed r.last, and
		// reclaiming anyway would strip quota from an upload that
		// is actively progressing. The idle check uses a fresh
		// clock read for the same reason.
		already := r.released || r.done || r.pins > 0 ||
			time.Since(r.last) <= uploadReservationIdleTTL
		if !already {
			r.released = true
		}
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
// space cannot be proven and reservation must fail closed. It goes
// through quotaFor (cache + singleflight probe + health overlay +
// current-cap recompute) instead of reading the cache directly: a
// cached row from before a reconnect mark or a cap change must not
// prove free space for a dead grant or over the new cap.
func (p *Pool) ensureFreshQuota(ctx context.Context, email string) error {
	p.quotaMu.Lock()
	hit, ok := p.quota[email]
	p.quotaMu.Unlock()
	if ok && time.Now().Before(hit.expires) {
		// Only Free/Health are read: skip applyQuotaCap's
		// Cap pointer copies.
		val := p.overlayQuotaHealth(hit.val)
		val.Free = p.quotaFreeCurrentCap(hit.val)
		if val.Free >= 0 && val.Health != HealthReconnectRequired {
			return nil
		}
		if val.Health == HealthReconnectRequired {
			return ErrStorageFull
		}
	}
	svc, stamp := p.ClientByEmailStamped(email)
	if svc == nil {
		return ErrNoAccounts
	}
	pctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	val := p.quotaFor(pctx, stamp, svc)
	if val.Free < 0 || val.Health == HealthReconnectRequired {
		return ErrStorageFull
	}
	return nil
}

// BestUploadAccountExcluding is BestUploadAccount skipping excluded emails,
// so the upload handler can retry the next account when reserving on the
// best one fails (race with a parallel upload).
func (p *Pool) BestUploadAccountExcluding(ctx context.Context, exclude map[string]bool) (string, int64, error) {
	return p.bestUploadAccountExcluding(ctx, exclude)
}
