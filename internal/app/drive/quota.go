package drive

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	gdrive "google.golang.org/api/drive/v3"
)

// CheckAccountQuota implements checkAccountQuota() (line 606-636):
// effective limit = min(real quota, ACCOUNT_STORAGE_CAP_BYTES).
func (p *Pool) CheckAccountQuota(ctx context.Context, stamp HealthStamp, svc *gdrive.Service) AccountQuota {
	q, _ := p.checkAccountQuota(ctx, stamp, svc)
	return q
}

// checkAccountQuota is CheckAccountQuota plus the probe error,
// so quotaFor can refuse to cache deadline/cancel rows (a
// caller- or probe-timeout verdict says nothing about the
// account and must not poison the error cache).
func (p *Pool) checkAccountQuota(ctx context.Context, stamp HealthStamp, svc *gdrive.Service) (AccountQuota, error) {
	// stamp was captured when svc was acquired: if the account is
	// reconnected or a backup is imported while this probe is in
	// flight, its verdict describes the old grant and must not mark
	// health afterwards (epoch/generation guard in markHealthStamp).
	// A probe that starts after the clear captures the new stamp, so
	// its success heals the account.
	email := stamp.Email
	about, err := svc.About.Get().Fields("storageQuota").Context(ctx).Do()
	if err != nil {
		p.HandleAuthError(stamp, err)
		log.Printf("Failed to check quota for %s: %s", logRef(email), errStatusForLog(err))
		q := AccountQuota{Email: email, Limit: 0, Usage: 0, Free: -1, Health: HealthError,
			HealthMessage: "Failed to check quota: " + err.Error()}
		if status, _ := p.AccountHealth(email); status == HealthReconnectRequired {
			// overlayQuotaHealth below applies the sticky mark.
		} else if !isContextErr(err) {
			// A cancelled caller or an expired probe deadline says
			// nothing about the account; do not record it as an
			// account error (a short leader deadline used to mark
			// healthy accounts HealthError for every waiter).
			p.markHealthStamp(stamp, HealthError, q.HealthMessage)
		}
		return p.overlayQuotaHealth(q), err
	}
	// Sticky reconnect_required is not whitewashed by this success (see
	// markHealth); reflect the recorded health in the result too.
	p.markHealthStamp(stamp, HealthOK, "")
	q := about.StorageQuota
	var limit, usage int64
	if q != nil {
		limit = q.Limit
		usage = q.Usage
	}
	// Round 39 low: clamp a negative limit/usage from a
	// buggy/hostile upstream -- a negative usage inflated
	// free past the limit and a negative limit poisoned
	// ActualLimit/cap math downstream.
	// Round 40 low: a NEGATIVE limit is a buggy/hostile
	// upstream answer, not an unlimited account -- it
	// used to clamp to 0 and then fall into the limit==0
	// "10 TB" estimate below, advertising ~10TB free on
	// garbage data. Keep it at 0 (no free space claimed);
	// only a genuine 0 (unlimited) gets the estimate.
	limitNegative := limit < 0
	if limitNegative {
		limit = 0
	}
	if usage < 0 {
		usage = 0
	}
	if limit == 0 && !limitNegative {
		limit = 10 * 1024 * 1024 * 1024 * 1024 // "10 TB" estimate by design
	}
	cap := p.cfg.AccountStorageCapBytes()
	effective := limit
	if cap > 0 && cap < limit {
		effective = cap
	}
	free := effective - usage
	if free < 0 {
		free = 0
	}
	q2 := AccountQuota{
		Email:       email,
		Limit:       effective,
		Usage:       usage,
		Free:        free,
		ActualLimit: limit,
		Cap:         &cap,
		Health:      HealthOK,
	}
	return p.overlayQuotaHealth(p.applyQuotaCap(q2)), nil
}

// isContextErr reports whether err is a caller cancellation or
// deadline expiry (possibly wrapped by the Google client).
func isContextErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// quotaErrorTTL caches failed quota probes only briefly: a transient
// error (or a just-reconnected account) must not stay "full/error" for
// the full success TTL and starve uploads.
const quotaErrorTTL = 5 * time.Second

// quotaProbeBackoff suppresses re-probing an account whose
// probe just timed out or hit a revoked grant. Deadline rows
// are deliberately never cached (round 7: a leader deadline
// must not poison the error cache) and a revoked grant
// invalidates its own quota row inside HandleAuthError, so
// without a separate backoff every StorageStatus poll / upload
// selection re-probed a blackhole account for the full
// quotaProbeTimeout and a dead grant forever. The backoff row
// is served instead (Free -1, health overlay still applied,
// no health mark recorded from the deadline) until it expires
// or an explicit invalidation (reconnect/cap change/adjust)
// clears it. A var so tests can shrink it.
var quotaProbeBackoff = 30 * time.Second

type quotaBackoffEntry struct {
	val   AccountQuota
	until time.Time
	epoch uint64
	gen   uint64
	// cacheEpoch is the pool cache epoch (ClearCaches) the
	// probe that wrote this row started against: a row from
	// before a clear must never be served after it, even if
	// its write landed in the clear's tail window.
	cacheEpoch uint64
}

// pendingQuotaDeduction is one completed upload's bytes that a
// fresh Google quota probe may not reflect yet. ReleaseAndAdjustQuota
// deducts from the cached entry, but invalidating that cache (the
// chunked-upload fresh-quota retry) used to drop the deduction
// entirely: the next probe could advertise pre-upload free space
// and the same bytes got reserved twice, overcommitting the
// account/cap until Google rejected a later upload. Pending
// deductions survive invalidation and are subtracted from every
// fresh probe until they expire (by then Google's quota reflects
// the upload; if a probe already reflected it, the subtraction is
// merely conservative for the TTL).
type pendingQuotaDeduction struct {
	bytes   int64
	expires time.Time
}

// pendingDeductionList is one account's pending deductions
// plus their running byte total. Probes used to re-sum the
// whole list under quotaMu on every fresh quota store —
// O(uploads in the TTL window) per probe, so a burst of
// small uploads made every concurrent probe scan the burst.
// total makes applying deductions O(expired prefix) instead:
// appends add to it, expiry pruning subtracts each entry
// exactly once, so both append and probe are amortized O(1).
// total saturates at MaxInt64 instead of overflowing.
type pendingDeductionList struct {
	entries []pendingQuotaDeduction
	total   int64
}

const pendingQuotaDeductionTTL = 3 * time.Minute

// pendingDeductionPruneInterval throttles the cross-account
// pending-deduction prune on upload append (see
// adjustQuotaAfterUploadLocked).
const pendingDeductionPruneInterval = 30 * time.Second

// saturatingAddPending adds bytes (> 0 on every production
// path) to a pending total, saturating instead of wrapping.
func saturatingAddPending(total, bytes int64) int64 {
	if bytes > 0 && total > (1<<63-1)-bytes {
		return 1<<63 - 1
	}
	return total + bytes
}

// prunePendingAccountLocked drops acct's expired deduction
// prefix and subtracts it from the running total. Appends
// are chronological with a constant TTL (expiry is
// time.Now().Add(TTL), monotonic-clock based), so expired
// entries form a prefix and each is scanned once over its
// lifetime. A hypothetically unsorted list (only a seeded
// test can build one) retains an expired entry behind a
// live prefix in the total until the prefix expires: that
// over-deducts — Free understated, never overcommitted —
// the safe direction for quota accounting. Caller holds
// quotaMu.
func (p *Pool) prunePendingAccountLocked(acct string, now time.Time) {
	list, ok := p.pendingDeductions[acct]
	if !ok {
		return
	}
	i := 0
	for i < len(list.entries) && !now.Before(list.entries[i].expires) {
		i++
	}
	if i == 0 {
		return
	}
	if i == len(list.entries) {
		delete(p.pendingDeductions, acct)
		return
	}
	if list.total == 1<<63-1 {
		// Saturated total: subtracting the expired prefix
		// would not recover the true remainder, so re-sum
		// the kept entries. Only reachable with exabytes
		// of uploads inside one TTL window; the re-sum is
		// O(kept) once, then totals are exact again.
		list.total = 0
		for _, d := range list.entries[i:] {
			list.total = saturatingAddPending(list.total, d.bytes)
		}
	} else {
		for _, d := range list.entries[:i] {
			list.total -= d.bytes
		}
		if list.total < 0 {
			list.total = 0
		}
	}
	kept := list.entries[i:]
	if i > 1024 && i*2 >= len(list.entries) {
		// Compact so the backing array stays proportional to
		// live entries instead of the burst peak.
		kept = append([]pendingQuotaDeduction(nil), kept...)
	}
	list.entries = kept
	p.pendingDeductions[acct] = list
}

// prunePendingDeductionsLocked prunes every account's expired
// deductions and stamps the throttle. Caller holds quotaMu.
func (p *Pool) prunePendingDeductionsLocked(now time.Time) {
	for acct := range p.pendingDeductions {
		p.prunePendingAccountLocked(acct, now)
	}
	p.pendingPruneAt = now
}

// applyPendingDeductionsLocked subtracts unexpired pending
// deductions from a freshly probed quota: prune the expired
// prefix (amortized O(1) per entry lifetime), then subtract
// the running total — no per-probe scan of live entries.
// Caller holds quotaMu.
func (p *Pool) applyPendingDeductionsLocked(email string, val AccountQuota) AccountQuota {
	if val.Free < 0 || len(p.pendingDeductions[email].entries) == 0 {
		return val
	}
	p.prunePendingAccountLocked(email, time.Now())
	pending := p.pendingDeductions[email].total
	if pending > 0 {
		val.Free -= pending
		if val.Free < 0 {
			val.Free = 0
		}
		if val.Usage > (1<<63-1)-pending {
			val.Usage = 1<<63 - 1
		} else {
			val.Usage += pending
		}
	}
	return val
}

// Crediting a delete (CreditQuotaAfterDeleteSnapshot)
// credits permanently-deleted bytes
// against the account's CACHED quota row (round 34, replacing
// round 33's cancel-pending + invalidate): pending upload
// deductions stay intact and the cache is NOT invalidated.
// The old scheme double-counted: cancelling pending by the
// deleted bytes and then re-probing meant the fresh probe
// (whose usage already reflected the delete) had the reduced
// pending subtracted, advertising the deleted bytes as free
// TWICE for the rest of the pending TTL and over-admitting
// uploads. Crediting the cached row is relative and exact:
// cached Usage already includes pending deductions and prior
// adjustments, so Usage -= freed / Free += freed is the true
// post-delete row. Returns false when there is no usable
// cached row (absent/expired/error): the caller then
// invalidates, and the fresh probe -- delete reflected,
// pending intact -- is likewise exact. The generation bump
// discards any pre-delete probe still in flight so it cannot
// overwrite the credit.
// QuotaDeleteSnapshot identifies the cached quota row an
// account had when a delete started (round 35). Credit
// after the delete is only exact against that same row:
// a probe stored while the delete ran may already reflect
// some or all of the freed bytes in its usage, and
// crediting it again double-counts them as free.
type QuotaDeleteSnapshot struct {
	rowSeq uint64
	valid  bool
}

// SnapshotQuotaForDelete captures email's current cached
// row identity. valid=false means there was no usable row
// at delete start; a row appearing later was probed
// mid-delete and likewise must not be credited (the
// caller invalidates instead, which is exact).
func (p *Pool) SnapshotQuotaForDelete(email string) QuotaDeleteSnapshot {
	if email == "" {
		return QuotaDeleteSnapshot{}
	}
	p.quotaMu.Lock()
	defer p.quotaMu.Unlock()
	hit, ok := p.quota[email]
	if !ok || hit.val.Free < 0 || !time.Now().Before(hit.expires) {
		return QuotaDeleteSnapshot{}
	}
	return QuotaDeleteSnapshot{rowSeq: hit.rowSeq, valid: true}
}

// CreditQuotaAfterDeleteSnapshot credits freed bytes
// bound to the row snapshotted before the delete started
// (round 35; the unbound wrapper was removed round 36 --
// snapshotting at credit time instead of delete start
// re-opened the double-count it exists to prevent, a
// footgun for any future caller). False when the cached
// row is not that row (a probe landed mid-delete), so
// the caller invalidates and the fresh probe is exact
// instead of double-counting.
func (p *Pool) CreditQuotaAfterDeleteSnapshot(email string, bytes int64, snap QuotaDeleteSnapshot) bool {
	if bytes <= 0 || email == "" || !snap.valid {
		return false
	}
	now := time.Now()
	p.quotaMu.Lock()
	hit, ok := p.quota[email]
	if !ok || hit.val.Free < 0 || !now.Before(hit.expires) ||
		hit.rowSeq != snap.rowSeq {
		p.quotaMu.Unlock()
		return false
	}
	delete(p.quotaBackoff, email)
	p.bumpBackoffClearGenLocked(email)
	p.bumpQuotaAcctGenLocked(email)
	// Round 37 low: clamp the credit to the snapshot
	// row's Usage. Freed bytes beyond Usage (usage
	// already reflected part of the delete, or the
	// freed figure overstates) previously inflated
	// Free past the true value until TTL, over-admitting
	// uploads against phantom space.
	credit := bytes
	if credit > hit.val.Usage {
		credit = hit.val.Usage
	}
	if credit < 0 {
		credit = 0
	}
	hit.val.Usage -= credit
	// Round 38 low: overflow-safe Free addition. An
	// unlimited row (Limit<=0, no clamp below) with Free
	// near MaxInt64 wrapped negative on credit, which
	// reads as an error row / zero free until TTL.
	if hit.val.Free > (1<<63-1)-credit {
		hit.val.Free = 1<<63 - 1
	} else {
		hit.val.Free += credit
	}
	if hit.val.Limit > 0 && hit.val.Free > hit.val.Limit {
		hit.val.Free = hit.val.Limit
	}
	p.quota[email] = hit
	p.quotaMu.Unlock()
	p.markStorageStatusStale(email)
	return true
}

// markStorageStatusStale flags accounts whose quota changed while
// a StorageStatus round is in flight, so its rows for them are
// served marked Stale instead of fresh (see invalidateQuota).
// Caller must not hold quotaMu (lock order quotaMu -> statusMu is
// only taken with quotaMu released, as in invalidateQuota).
func (p *Pool) markStorageStatusStale(emails ...string) {
	if len(emails) == 0 {
		return
	}
	p.statusMu.Lock()
	if p.statusCall != nil {
		if p.statusCall.invalidated == nil {
			p.statusCall.invalidated = map[string]bool{}
		}
		for _, e := range emails {
			p.statusCall.invalidated[e] = true
		}
	}
	p.statusMu.Unlock()
}

func quotaCacheTTL(q AccountQuota) time.Duration {
	if q.Health != HealthOK || q.Free < 0 {
		return quotaErrorTTL
	}
	return quotaTTL
}

// quotaCap is the current per-account cap (0 = uncapped, or no
// config in unit-test pools).
func (p *Pool) quotaCap() int64 {
	if p.cfg == nil {
		return 0
	}
	return p.cfg.AccountStorageCapBytes()
}

// applyQuotaCap recomputes a quota row against the CURRENT cap.
// Cached/probed rows embed the cap from probe time; a cap change
// racing the probe (or landing after it, before the row is
// acted on) must sequence correctly — the row a caller acts on
// always reflects the cap in force when it is returned, without
// a re-probe: effective limit and free derive from ActualLimit
// and Usage (which already include pending/adjust deductions).
// Error rows (Free < 0) and rows without an actual limit pass
// through. The Cap pointer is always copied so callers cannot
// mutate the cached row through it.
func (p *Pool) applyQuotaCap(q AccountQuota) AccountQuota {
	if q.Cap != nil {
		capCopy := *q.Cap
		q.Cap = &capCopy
	}
	if p.cfg == nil || q.Free < 0 || q.ActualLimit <= 0 {
		return q
	}
	cap := p.quotaCap()
	effective := q.ActualLimit
	if cap > 0 && cap < effective {
		effective = cap
	}
	q.Limit = effective
	q.Cap = &cap
	q.Free = effective - q.Usage
	if q.Free < 0 {
		q.Free = 0
	}
	return q
}

// quotaFreeCurrentCap is applyQuotaCap's Free recompute
// without the Cap pointer copies: internal reservation
// checks read only Free, and paying two allocations per
// Grow/ReserveUpload for a pointer nobody reads was waste.
func (p *Pool) quotaFreeCurrentCap(q AccountQuota) int64 {
	if p.cfg == nil || q.Free < 0 || q.ActualLimit <= 0 {
		return q.Free
	}
	effective := q.ActualLimit
	if cap := p.quotaCap(); cap > 0 && cap < effective {
		effective = cap
	}
	free := effective - q.Usage
	if free < 0 {
		return 0
	}
	return free
}

// overlayQuotaHealth applies the account's CURRENT recorded
// health to a quota row, for every quotaFor caller (panel,
// upload selection, reservation): a cached/probed "ok" row from
// before a reconnect/error mark must not present or select the
// account as healthy. reconnect_required is sticky in both
// directions here — a row already marked reconnect stays marked
// until a fresh probe after ClearHealth (which invalidates the
// cache) replaces it.
func (p *Pool) overlayQuotaHealth(q AccountQuota) AccountQuota {
	status, message := p.AccountHealth(q.Email)
	switch {
	case status == HealthReconnectRequired:
		q.Health, q.HealthMessage = status, message
	case status == HealthError && q.Health == HealthOK:
		q.Health, q.HealthMessage = status, message
	}
	return q
}

// transformQuota is the return-side sequencing for quota rows:
// current cap, then current health.
func (p *Pool) transformQuota(q AccountQuota) AccountQuota {
	return p.overlayQuotaHealth(p.applyQuotaCap(q))
}

func (p *Pool) quotaGeneration() uint64 {
	p.quotaMu.Lock()
	defer p.quotaMu.Unlock()
	return p.quotaGen
}

// quotaGenSnapshot identifies the quota-cache generation state
// for ONE account: the pool-wide epoch plus the account's own
// generation. Invalidating account A bumps only A's generation,
// so B's in-flight probe store survives.
type quotaGenSnapshot struct {
	global uint64
	acct   uint64
	// epoch is the pool cache epoch (ClearCaches) at snapshot
	// time: a probe that started before a changed-snapshot swap
	// must not store its old-grant row after it, even if it
	// captured its generation after the quota map was cleared
	// but before the epoch bump at the end of ClearCaches.
	epoch uint64
}

func (p *Pool) quotaGenerationFor(email string) quotaGenSnapshot {
	p.quotaMu.Lock()
	defer p.quotaMu.Unlock()
	return p.quotaGenSnapshotLocked(email)
}

// quotaGenSnapshotLocked snapshots the generation state for
// email. Caller holds quotaMu.
func (p *Pool) quotaGenSnapshotLocked(email string) quotaGenSnapshot {
	return quotaGenSnapshot{global: p.quotaGen, acct: p.quotaAcctGen[email], epoch: p.cacheEpoch.Load()}
}

// quotaGenCurrentLocked reports whether snap is still current
// for email. Caller holds quotaMu.
func (p *Pool) quotaGenCurrentLocked(email string, snap quotaGenSnapshot) bool {
	return snap.global == p.quotaGen && snap.acct == p.quotaAcctGen[email] &&
		snap.epoch == p.cacheEpoch.Load()
}

// bumpQuotaAcctGenLocked advances one account's quota
// generation and detaches its in-flight singleflight probe (a
// caller arriving after the invalidation must not join a probe
// that started before it). Caller holds quotaMu.
func (p *Pool) bumpQuotaAcctGenLocked(email string) {
	p.bumpQuotaAcctGenOnlyLocked(email)
	p.detachQuotaCallsLocked(map[string]bool{email: true})
}

// bumpQuotaAcctGenOnlyLocked is the generation bump without the
// probe detach, for callers detaching a batch at once.
func (p *Pool) bumpQuotaAcctGenOnlyLocked(email string) {
	if p.quotaAcctGen == nil {
		p.quotaAcctGen = map[string]uint64{}
	}
	// Bound growth from removed/renamed accounts (the map was
	// only reset by pool-wide clears): evicting an entry drops
	// that account's in-flight probe store (generation
	// mismatch). Values come from the monotonic
	// quotaAcctGenCounter, never a per-account increment, so
	// an evicted-then-rebumped account cannot reissue the
	// exact value a pre-trim probe snapshotted (ABA).
	trimMapSample(p.quotaAcctGen, quotaProbeSeqMax)
	p.quotaAcctGenCounter++
	p.quotaAcctGen[email] = p.quotaAcctGenCounter
}

// detachQuotaCallsLocked detaches in-flight probes for the given
// accounts in ONE scan of quotaCalls (round 33 low: invalidating
// N accounts used to scan the whole call map per account under
// quotaMu). Caller holds quotaMu.
func (p *Pool) detachQuotaCallsLocked(emails map[string]bool) {
	for key, call := range p.quotaCalls {
		if emails[key.email] {
			delete(p.quotaCalls, key)
			// Mark superseded BEFORE cancelling: waiters on
			// this call must re-join/re-probe instead of
			// returning the cancelled row (an upload
			// adjustment cancelling a selection probe used
			// to surface as a false ErrStorageFull).
			call.superseded = true
			// Cancel the detached probe: its result is already
			// generation-stale, and letting it run to its
			// timeout only to discard it wastes a Google call
			// slot while the replacement probe runs in parallel.
			if call.cancel != nil {
				call.cancel()
			}
		}
	}
}

// storeQuotaGen caches a probed quota only if the quota generation is
// unchanged since the probe started: an invalidate/adjust/clear racing
// the probe must not be overwritten by its stale result.
func (p *Pool) storeQuotaGen(email string, val AccountQuota, gen quotaGenSnapshot) AccountQuota {
	p.quotaMu.Lock()
	defer p.quotaMu.Unlock()
	return p.storeQuotaGenLocked(email, val, gen, true, HealthStamp{})
}

// storeQuotaGenLocked is storeQuotaGen under quotaMu. cacheable
// is false for deadline/cancel probe rows: they are returned to
// the caller (with pending deductions applied) but never cached,
// so a timed-out probe cannot poison the error cache for the
// next caller.
func (p *Pool) storeQuotaGenLocked(email string, val AccountQuota, gen quotaGenSnapshot, cacheable bool, stamp HealthStamp) AccountQuota {
	// Pending completed-upload deductions apply whether or not the
	// probe result is cacheable: the caller must not act on
	// pre-upload free space either.
	val = p.applyPendingDeductionsLocked(email, val)
	if !cacheable || !p.quotaGenCurrentLocked(email, gen) {
		return val
	}
	if p.quota == nil {
		p.quota = map[string]quotaEntry{}
	}
	// Stamp the row with the grant that probed it (round 33
	// low): a caller holding a different grant generation must
	// not be served this row (see quotaCached) — the window
	// between a reconnect's generation bump and its quota
	// invalidation otherwise served the old grant's row, error
	// rows included, to the new grant.
	p.quotaRowSeqCounter++
	p.quota[email] = quotaEntry{val: val, expires: time.Now().Add(quotaCacheTTL(val)),
		epoch: stamp.epoch, gen: stamp.gen, stamped: stamp.captured,
		rowSeq: p.quotaRowSeqCounter}
	return val
}

// Per-account probe sequencing: quotaGen only changes on
// invalidate/adjust/clear, so two overlapping probes of the SAME
// account share a generation and the slower (older) probe finishing
// last would overwrite the newer probe's fresher result. Each probe
// takes a sequence number when it starts; only the latest-started
// probe for an account may store. An older probe that finishes
// first still stores (nothing fresher exists yet) and is then
// overwritten by the newer one; an older probe finishing after a
// newer probe has started is dropped. The sequence map lives on
// the Pool under quotaMu (see pool.go), so begin/store and
// InvalidateQuota's coalescing snapshot are one critical section
// each — no second mutex, no snapshot-outside-the-lock race.

// beginQuotaProbe registers a probe start for email and returns its
// sequence number.
func (p *Pool) beginQuotaProbe(email string) uint64 {
	p.quotaMu.Lock()
	defer p.quotaMu.Unlock()
	return p.beginQuotaProbeLocked(email)
}

// beginQuotaProbeLocked is beginQuotaProbe under quotaMu.
func (p *Pool) beginQuotaProbeLocked(email string) uint64 {
	if p.quotaProbeSeq == nil {
		p.quotaProbeSeq = map[string]uint64{}
	}
	// Bound growth from removed/renamed accounts: values come
	// from the monotonic counter, so evicting entries only drops
	// in-flight stores (sequence mismatch), never resurrects one.
	trimMapSample(p.quotaProbeSeq, quotaProbeSeqMax)
	p.quotaProbeSeqCounter++
	p.quotaProbeSeq[email] = p.quotaProbeSeqCounter
	return p.quotaProbeSeqCounter
}

// quotaProbeSeqMax bounds the per-account probe sequence map
// (accounts are normally a dozen; this only fires on churn).
const quotaProbeSeqMax = 4096

// storeQuotaProbe is storeQuotaGen plus the probe-sequence check: a
// probe superseded by a newer probe of the same account must not
// overwrite the newer result.
func (p *Pool) storeQuotaProbe(email string, val AccountQuota, gen quotaGenSnapshot, seq uint64) AccountQuota {
	return p.storeQuotaProbeEx(email, val, gen, seq, true)
}

// storeQuotaProbeEx is storeQuotaProbe with the cacheable flag
// for deadline/cancel rows (see storeQuotaGenLocked). Sequence
// check and store are one quotaMu critical section: a newer
// probe cannot begin and store between them.
// storeQuotaProbeStamp is storeQuotaProbeEx with grant-stamp
// validation at store time (see withCurrentStamp): a probe
// registered after ClearCaches by a caller holding a pre-swap
// client must not refill the cleared quota cache with an
// old-grant row.
func (p *Pool) storeQuotaProbeStamp(stamp HealthStamp, val AccountQuota, gen quotaGenSnapshot, seq uint64, cacheable bool) AccountQuota {
	stored := val
	p.withCurrentStamp(stamp, func() {
		stored = p.storeQuotaProbeExStamp(stamp, val, gen, seq, cacheable)
	})
	return stored
}

func (p *Pool) storeQuotaProbeEx(email string, val AccountQuota, gen quotaGenSnapshot, seq uint64, cacheable bool) AccountQuota {
	return p.storeQuotaProbeExStamp(HealthStamp{Email: email}, val, gen, seq, cacheable)
}

func (p *Pool) storeQuotaProbeExStamp(stamp HealthStamp, val AccountQuota, gen quotaGenSnapshot, seq uint64, cacheable bool) AccountQuota {
	email := stamp.Email
	p.quotaMu.Lock()
	defer p.quotaMu.Unlock()
	if seq != p.quotaProbeSeq[email] {
		// A newer probe started after this one; its result wins for
		// the cache, but this caller still gets pending deductions
		// applied to the value it acts on.
		return p.applyPendingDeductionsLocked(email, val)
	}
	// Unstamped store (email-only caller): not captured from
	// the pool, so pass an empty stamp and the row stays
	// unstamped. A captured stamp may legitimately have
	// epoch==gen==0 (first grant) and must pin the row.
	storeStamp := stamp
	if !stamp.captured {
		storeStamp = HealthStamp{}
	}
	return p.storeQuotaGenLocked(email, val, gen, cacheable, storeStamp)
}

// quotaCallKey identifies one in-flight quota probe: account
// plus the health identity (epoch/generation) of the grant it
// probes, so a reconnected grant never joins the old grant's
// probe.
type quotaCallKey struct {
	email string
	epoch uint64
	gen   uint64
}

type quotaCall struct {
	done chan struct{}
	val  AccountQuota
	// cancel stops the detached probe on invalidation (see
	// bumpQuotaAcctGenLocked); set at registration under quotaMu.
	cancel context.CancelFunc
	// superseded is set under quotaMu when invalidation/
	// adjustment/clear cancels this probe: waiters re-join a
	// fresh probe (bounded) instead of returning the
	// cancelled row. A genuine probe timeout does NOT set it.
	superseded bool
	// backoffClearGen snapshots quotaBackoffClearGen at
	// registration for the atomic backoff-write check.
	backoffClearGen uint64
}

// maxQuotaSupersededRetries bounds quotaFor re-joins after
// invalidation cancels the probe it waited on: an invalidation
// storm must not loop a caller (and amplify probes) forever.
const maxQuotaSupersededRetries = 3

// quotaReturn is quotaFor's return-side sequencing: current
// cap + health overlay, and grant-stamp validation — a row
// probed/cached under a since-replaced grant is not served as
// current (the caller retries with a fresh client/stamp).
func (p *Pool) quotaReturn(stamp HealthStamp, val AccountQuota) AccountQuota {
	if !p.stampCurrent(stamp) {
		return AccountQuota{Email: stamp.Email, Free: -1, Health: HealthError,
			HealthMessage: "Account grant changed during quota check; retry."}
	}
	return p.transformQuota(val)
}

// quotaFor returns the cached quota when fresh, otherwise
// refreshes it. Concurrent cache misses for the same account
// share one probe (singleflight): panel polls, upload selection
// and reservation checks arriving together used to each fire
// their own About.Get. Every return path — cache hit, leader,
// waiter — is sequenced through transformQuota (current cap +
// current health overlay), so no caller acts on a row that
// predates a cap change or a reconnect mark.
// quotaCached serves a fresh cached quota row or an
// unexpired probe-backoff row for stamp's exact grant
// without probing, reporting false when neither applies
// (the caller then goes through quotaFor's singleflight
// probe). Account selection and StorageStatus try this
// synchronously per account first: with every row cache-
// fresh they spawn no goroutine, timer or semaphore wait
// per account at all. A ClearCaches landing during the read
// reports false instead of serving the pre-clear row; the
// caller's quotaFor re-read then sees the cleared cache.
func (p *Pool) quotaCached(stamp HealthStamp) (AccountQuota, bool) {
	epoch := p.cacheEpoch.Load()
	p.quotaMu.Lock()
	if hit, ok := p.quota[stamp.Email]; ok && time.Now().Before(hit.expires) &&
		(!hit.stamped || (hit.epoch == stamp.epoch && hit.gen == stamp.gen)) {
		val := hit.val
		p.quotaMu.Unlock()
		if p.cacheEpoch.Load() != epoch {
			return AccountQuota{}, false
		}
		return p.quotaReturn(stamp, val), true
	}
	if backoff, ok := p.quotaBackoff[stamp.Email]; ok &&
		backoff.cacheEpoch == epoch &&
		backoff.epoch == stamp.epoch && backoff.gen == stamp.gen &&
		time.Now().Before(backoff.until) {
		val := backoff.val
		p.quotaMu.Unlock()
		if p.cacheEpoch.Load() != epoch {
			return AccountQuota{}, false
		}
		return p.quotaReturn(stamp, val), true
	}
	p.quotaMu.Unlock()
	return AccountQuota{}, false
}

func (p *Pool) quotaFor(ctx context.Context, stamp HealthStamp, svc *gdrive.Service) AccountQuota {
	email := stamp.Email
	if err := ctx.Err(); err != nil {
		return AccountQuota{Email: email, Free: -1, Health: HealthError,
			HealthMessage: "Quota check cancelled: " + err.Error()}
	}
	if val, ok := p.quotaCached(stamp); ok {
		return val
	}
	key := quotaCallKey{email: email, epoch: stamp.epoch, gen: stamp.gen}
	epochRetried := false
	supersededRetries := 0
	for {
		epoch := p.cacheEpoch.Load()
		p.quotaMu.Lock()
		hit, ok := p.quota[email]
		gen := p.quotaGenSnapshotLocked(email)
		if ok && hit.stamped && (hit.epoch != stamp.epoch || hit.gen != stamp.gen) {
			ok = false // probed under another grant generation
		}
		if ok && time.Now().Before(hit.expires) {
			p.quotaMu.Unlock()
			// A ClearCaches (changed-snapshot swap) landed while
			// the hit was being read: it describes the old grant.
			// Re-read once against the cleared cache instead of
			// serving it after the swap.
			if p.cacheEpoch.Load() != epoch && !epochRetried {
				epochRetried = true
				continue
			}
			return p.quotaReturn(stamp, hit.val)
		}
		// Probe backoff: a recent deadline/revoked failure for
		// this exact grant generation is served instead of
		// re-probing (see quotaProbeBackoff). An unexpired
		// backoff for a DIFFERENT grant generation is left
		// alone: a stale-stamp caller must not delete the
		// fresh grant's backoff (it probes instead, and its
		// store/backoff writes are stamp-gated).
		if backoff, ok := p.quotaBackoff[email]; ok {
			if backoff.cacheEpoch != epoch {
				// Written by a probe from before a
				// ClearCaches: never served after the
				// clear, and useless to every grant.
				delete(p.quotaBackoff, email)
			} else if time.Now().Before(backoff.until) {
				if backoff.epoch == stamp.epoch && backoff.gen == stamp.gen {
					val := backoff.val
					p.quotaMu.Unlock()
					// Same epoch recheck as the cache-hit
					// path above: a ClearCaches landing
					// while the row was read must not let
					// the pre-clear backoff answer after
					// the swap.
					if p.cacheEpoch.Load() != epoch && !epochRetried {
						epochRetried = true
						continue
					}
					return p.quotaReturn(stamp, val)
				}
			} else {
				delete(p.quotaBackoff, email) // expired: useless to every grant
			}
		}
		if p.quotaCalls == nil {
			p.quotaCalls = map[quotaCallKey]*quotaCall{}
		}
		call, flying := p.quotaCalls[key]
		if !flying {
			// The probe context is created at registration so
			// invalidation can cancel the detached probe; it is
			// detached from the leader's cancellation (values
			// kept) with its own quotaProbeTimeout budget.
			probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), quotaProbeTimeout)
			call = &quotaCall{done: make(chan struct{}), cancel: cancel,
				backoffClearGen: p.quotaBackoffClearGen[email]}
			p.quotaCalls[key] = call
			// Register the probe sequence in the same critical
			// section that publishes the call, so an
			// InvalidateQuota coalescing snapshot taken after
			// this point always sees the probe start.
			seq := p.beginQuotaProbeLocked(email)
			go p.runQuotaProbe(probeCtx, key, call, stamp, svc, gen, seq)
		}
		p.quotaMu.Unlock()
		// Leader and waiters alike return promptly on their own
		// cancellation; the shared probe continues detached (see
		// runQuotaProbe) for the remaining waiters and the cache.
		select {
		case <-call.done:
			if err := ctx.Err(); err != nil {
				return AccountQuota{Email: email, Free: -1, Health: HealthError,
					HealthMessage: "Quota check cancelled: " + err.Error()}
			}
			if call.superseded && supersededRetries < maxQuotaSupersededRetries {
				// Invalidation/adjustment cancelled the probe
				// we waited on (not our own ctx): its cancelled
				// row says nothing about the account. Re-join
				// a fresh probe instead of surfacing a false
				// ErrStorageFull — unless the grant itself
				// changed, in which case re-probing with the
				// old client/stamp is pointless.
				if !p.stampCurrent(stamp) {
					return p.quotaReturn(stamp, call.val)
				}
				supersededRetries++
				continue
			}
			return p.quotaReturn(stamp, call.val)
		case <-ctx.Done():
			return AccountQuota{Email: email, Free: -1, Health: HealthError,
				HealthMessage: "Quota check cancelled: " + ctx.Err().Error()}
		}
	}
}

// runQuotaProbe executes the shared quota probe for one
// singleflight call. The probe gets its OWN quotaProbeTimeout
// budget, detached from the leader's context: the leader's
// deadline (a panel disconnect, a short upload-selection budget)
// must not bound the shared probe, or every waiter inherits a
// deadline error row — which then used to be cached and mark
// the account HealthError. Deadline/cancel rows are still
// returned to waiters but never cached and never mark health
// (checkAccountQuota).
func (p *Pool) runQuotaProbe(probeCtx context.Context, key quotaCallKey, call *quotaCall, stamp HealthStamp, svc *gdrive.Service, gen quotaGenSnapshot, seq uint64) {
	val, err := p.checkAccountQuota(probeCtx, stamp, svc)
	if call.cancel != nil {
		call.cancel()
	}
	stored := p.storeQuotaProbeStamp(stamp, val, gen, seq, !isContextErr(err))
	// Record probe backoff for deadline/revoked failures (see
	// quotaProbeBackoff). The check and the write are atomic
	// under quotaMu (inside withCurrentStamp's stamp check):
	//   - an explicit backoff clear (InvalidateQuota/adjust)
	//     since registration bumps quotaBackoffClearGen and
	//     drops the write — it can no longer land after the
	//     clear and resurrect a backoff the operator cleared;
	//   - a pool-wide clear bumps quotaGen and drops it;
	//   - a deadline caused by invalidation cancelling this
	//     probe must NOT back off (the next caller re-probes),
	//     so deadline backoff additionally requires the full
	//     generation to still be current;
	//   - a revoked grant invalidated itself inside
	//     HandleAuthError (account generation stale by
	//     construction, backoff-clear generation deliberately
	//     not bumped), so stamp + clear-generation currency
	//     are its guards; a reconnect fails the stamp check.
	if isTokenRevoked(err) || isContextErr(err) {
		// Trim outside healthMu (see ancestrySetSeqVisited).
		p.quotaMu.Lock()
		trimMapSample(p.quotaBackoff, quotaProbeSeqMax)
		p.quotaMu.Unlock()
		revoked := isTokenRevoked(err)
		p.withCurrentStamp(stamp, func() {
			p.quotaMu.Lock()
			defer p.quotaMu.Unlock()
			if p.quotaBackoffClearGen[stamp.Email] != call.backoffClearGen ||
				gen.global != p.quotaGen ||
				gen.epoch != p.cacheEpoch.Load() ||
				(!revoked && !p.quotaGenCurrentLocked(stamp.Email, gen)) {
				// The cacheEpoch check covers a probe
				// registered in ClearCaches' tail window
				// (quota map already cleared, epoch not
				// yet bumped): its quotaGen already
				// matches, but the row it would write
				// describes the pre-clear grant and must
				// not be served after the clear.
				return
			}
			if p.quotaBackoff == nil {
				p.quotaBackoff = map[string]quotaBackoffEntry{}
			}
			p.quotaBackoff[stamp.Email] = quotaBackoffEntry{
				val: stored, until: time.Now().Add(quotaProbeBackoff),
				epoch: stamp.epoch, gen: stamp.gen, cacheEpoch: gen.epoch,
			}
		})
	} else if err == nil {
		// Success clears only THIS grant's backoff: a
		// stale-stamp success must not delete the fresh
		// grant's backoff row.
		p.quotaMu.Lock()
		if backoff, ok := p.quotaBackoff[stamp.Email]; ok &&
			backoff.epoch == stamp.epoch && backoff.gen == stamp.gen {
			delete(p.quotaBackoff, stamp.Email)
		}
		p.quotaMu.Unlock()
	}
	p.quotaMu.Lock()
	if p.quotaCalls[key] == call {
		delete(p.quotaCalls, key)
	}
	call.val = stored
	close(call.done)
	p.quotaMu.Unlock()
}

// storageStatusCall is one in-flight StorageStatus probe round shared
// by concurrent callers (singleflight). gen is the pool's status
// generation when the round started; if the pool accounts change
// mid-round the generation moves and the round's results are stale
// for every waiter, not just for new callers.
type storageStatusCall struct {
	done    chan struct{}
	results []AccountQuota
	gen     uint64
	// skipped: the round was superseded while queued for a probe
	// slot and never probed; waiters must re-join, not serve it.
	skipped bool
	// abandoned is closed by invalidateStorageStatus while this
	// call is the current one, so a round still QUEUED for a probe
	// slot wakes and exits instead of piling up behind the probing
	// rounds (unbounded queued goroutines in an invalidate storm).
	abandoned chan struct{}
	// invalidated holds accounts whose cached quota was invalidated
	// (per-account, e.g. an upload switch) while this round was in
	// flight: their rows may predate the invalidation and are
	// marked Stale on return instead of served as fresh. Guarded
	// by statusMu.
	invalidated map[string]bool
}

// maxStorageStatusRounds bounds concurrently probing rounds,
// detached ones included.
const maxStorageStatusRounds = 2

// invalidateStorageStatus detaches any in-flight StorageStatus
// round and bumps the status generation: the detached round keeps
// running for nobody (its probe results are discarded by waiters,
// and its quota-cache stores are already generation-guarded), the
// next caller starts a fresh round against the current pool, and
// callers already waiting on the old round loop around and join
// the fresh one instead of returning quotas for accounts that may
// have been connected/removed/reconnected meanwhile. Called on
// every pool-account change inside the drive package: Load (via
// ClearCaches), SetClient, ClearHealth/ClearAllHealth
// (connect/reconnect/backup import).
func (p *Pool) invalidateStorageStatus() {
	p.statusMu.Lock()
	p.statusGen++
	if p.statusCall != nil && p.statusCall.abandoned != nil {
		close(p.statusCall.abandoned)
	}
	p.statusCall = nil
	p.statusMu.Unlock()
}

// quotaProbeTimeout bounds one account's quota probe inside a
// StorageStatus round, so a single dead account cannot stall the panel
// (or hold the singleflight) for the whole round deadline. A var so
// tests can shrink it.
var quotaProbeTimeout = 15 * time.Second

// storageStatusRoundTimeout bounds a whole shared probe round.
var storageStatusRoundTimeout = 60 * time.Second

// storageStatusWaitTimeout bounds one caller's total wait across
// re-joins (two detached rounds probing ahead of it, plus its own).
var storageStatusWaitTimeout = 150 * time.Second

// StorageStatus lists quotas for all pooled accounts in parallel.
// Concurrent callers share a single probe round (the panel polls this
// endpoint; each round is one Google call per account).
//
// Cancellation: the shared round runs detached (one caller disconnecting
// does not poison it for the others), but every caller — including the
// one that started the round — returns promptly with nil when its own
// context ends instead of waiting for the round. Per-account probes have
// their own timeout (quotaProbeTimeout) inside the round deadline.
//
// Pool changes: if the accounts change while a round is in flight
// (invalidateStorageStatus), waiters do not return that round's
// stale account set — they loop and join/start a round probed
// against the current pool. The loop only repeats when a pool
// change actually landed during the wait.
func (p *Pool) StorageStatus(ctx context.Context) []AccountQuota {
	results, _ := p.StorageStatusStale(ctx)
	return results
}

// StorageStatusStale is StorageStatus plus whether the returned
// rows are stale (a superseded round served because the re-join
// budget ran out). Stale rows also carry AccountQuota.Stale, and
// the handler mirrors it in a response header, so stale numbers
// are never presented as fresh.
func (p *Pool) StorageStatusStale(ctx context.Context) ([]AccountQuota, bool) {
	// Bounded re-joins: a pool-change storm must not loop a caller
	// (and amplify Google probes) forever. After the cap the
	// latest round's results are returned even if the generation
	// moved again — slightly stale beats never answering — but
	// marked stale. Globally, at most maxStorageStatusRounds
	// rounds probe at once (detached rounds count); a queued round
	// superseded before it starts probing abandons its queue slot
	// immediately (see abandoned), so at most one round ever waits
	// for a slot. Skipped rounds never probed, so re-joining after
	// one does not consume the stale-serving budget — a fresh
	// caller queued behind two detached rounds used to burn all
	// re-joins on skipped rounds and return an empty stale list
	// while accounts existed. The overall wait is still bounded
	// (storageStatusWaitTimeout) so a continuous invalidate storm
	// cannot pin the caller.
	waitCtx, waitCancel := context.WithTimeout(ctx, storageStatusWaitTimeout)
	defer waitCancel()
	var lastProbed []AccountQuota
	for attempt := 0; ; {
		p.statusMu.Lock()
		if p.statusRoundSem == nil {
			p.statusRoundSem = make(chan struct{}, maxStorageStatusRounds)
		}
		sem := p.statusRoundSem
		if p.statusCall == nil {
			call := &storageStatusCall{done: make(chan struct{}), abandoned: make(chan struct{}), gen: p.statusGen}
			p.statusCall = call
			go func() {
				select {
				case sem <- struct{}{}:
				case <-call.abandoned:
					call.skipped = true
					call.results = []AccountQuota{}
					close(call.done)
					return
				}
				defer func() { <-sem }()
				p.statusMu.Lock()
				current := p.statusCall == call && call.gen == p.statusGen
				p.statusMu.Unlock()
				if !current {
					call.skipped = true
					call.results = []AccountQuota{}
					close(call.done)
					return
				}
				probeCtx, cancel := context.WithTimeout(context.Background(), storageStatusRoundTimeout)
				results := p.storageStatusProbe(probeCtx)
				cancel()
				p.statusMu.Lock()
				if p.statusCall == call {
					p.statusCall = nil
				}
				p.statusMu.Unlock()
				call.results = results
				close(call.done)
			}()
		}
		call := p.statusCall
		p.statusMu.Unlock()

		select {
		case <-call.done:
			p.statusMu.Lock()
			current := call.gen == p.statusGen && !call.skipped
			invalidated := call.invalidated
			p.statusMu.Unlock()
			if !call.skipped && call.results != nil {
				lastProbed = call.results
			}
			if current {
				if len(invalidated) == 0 {
					return call.results, false
				}
				rows := make([]AccountQuota, len(call.results))
				copy(rows, call.results)
				for i := range rows {
					if invalidated[rows[i].Email] {
						rows[i].Stale = true
					}
				}
				return rows, true
			}
			if call.skipped {
				// Never probed: re-join without consuming the
				// stale budget; waitCtx bounds the total wait.
				if waitCtx.Err() != nil {
					if ctx.Err() != nil {
						return nil, false
					}
					return staleRows(lastProbed), true
				}
				continue
			}
			attempt++
			if attempt > 4 {
				return staleRows(lastProbed), true
			}
			if ctx.Err() != nil {
				return nil, false
			}
		case <-waitCtx.Done():
			if ctx.Err() != nil {
				return nil, false
			}
			return staleRows(lastProbed), true
		}
	}
}

// staleRows copies rows with every row marked Stale (nil becomes an
// empty non-nil slice: nil would read as caller cancellation).
func staleRows(rows []AccountQuota) []AccountQuota {
	if rows == nil {
		return []AccountQuota{}
	}
	stale := make([]AccountQuota, len(rows))
	copy(stale, rows)
	for i := range stale {
		stale[i].Stale = true
	}
	return stale
}

func (p *Pool) storageStatusProbe(ctx context.Context) []AccountQuota {
	emails := p.Emails()
	// Rows carry the pool's degraded state (json:"-": handlers
	// surface it via LoadStatus; see AccountQuota.Degraded).
	// Every pooled account is removable (see
	// RemovableEmailSet), so no per-round removable map.
	degraded := p.LoadStatus().Degraded
	results := make([]AccountQuota, len(emails))
	// Cache-fresh rows are served synchronously (quotaCached):
	// a panel poll inside quotaTTL spawns no goroutine, timer
	// or semaphore wait per account. Only misses fan out.
	type miss struct {
		i     int
		email string
		svc   *gdrive.Service
		stamp HealthStamp
	}
	var misses []miss
	for i, email := range emails {
		svc, stamp := p.ClientByEmailStamped(email)
		if svc == nil {
			results[i] = p.overlayQuotaHealth(AccountQuota{Email: email, Free: -1, Health: HealthError,
				Removable: true, Degraded: degraded,
				HealthMessage: "Account client unavailable."})
			continue
		}
		if q, ok := p.quotaCached(stamp); ok {
			q.Removable = true
			q.Degraded = degraded
			results[i] = q
			continue
		}
		misses = append(misses, miss{i, email, svc, stamp})
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, parallelScanLimit)
	for _, m := range misses {
		wg.Add(1)
		go func(m miss) {
			defer wg.Done()
			if !acquireScanSlot(ctx, sem) {
				results[m.i] = p.overlayQuotaHealth(AccountQuota{Email: m.email, Free: -1, Health: HealthError,
					Removable: true, Degraded: degraded,
					HealthMessage: "Quota check timed out."})
				return
			}
			defer func() { <-sem }()
			// Per-account timeout: one hung account gets an
			// error row, the rest of the round proceeds.
			// quotaFor serves the 60s quota cache when fresh
			// (a row may have landed since the fast path
			// above): StorageStatus used to bypass it and
			// re-probe every account on every panel poll
			// (12 About.Get per click, two clicks = 24),
			// while BestUploadAccount already trusted the
			// cache. Uploads/completion invalidate or adjust
			// the cache, so a cached row is at most quotaTTL
			// old.
			pctx, cancel := context.WithTimeout(ctx, quotaProbeTimeout)
			// quotaFor already overlays current health and
			// recomputes against the current cap.
			q := p.quotaFor(pctx, m.stamp, m.svc)
			cancel()
			q.Removable = true
			q.Degraded = degraded
			results[m.i] = q
		}(m)
	}
	wg.Wait()
	return results
}

// ObservableRemovable exposes the removable account set for handlers:
// every pooled account, service-account-only included.
func (p *Pool) ObservableRemovable() map[string]bool { return p.RemovableEmailSet() }

// BestUploadAccount mirrors getBestUploadAccount() with a 60s quota cache:
// the account with the most effective free bytes wins.
func (p *Pool) BestUploadAccount(ctx context.Context) (string, int64, error) {
	return p.bestUploadAccountExcluding(ctx, nil)
}

// bestUploadAccountExcluding is BestUploadAccount skipping
// excluded emails (the upload handler retries the next
// account when reserving on the best one fails). Cache-fresh
// quota rows are read synchronously (quotaCached); only
// misses fan out to goroutines, so the common all-cached
// selection spawns nothing.
func (p *Pool) bestUploadAccountExcluding(ctx context.Context, exclude map[string]bool) (string, int64, error) {
	if p.Size() == 0 {
		return "", 0, ErrPoolEmpty
	}
	// Reclaim idle-expired reservations before selecting, so
	// an abandoned upload does not skew the choice forever
	// (throttled; see SweepExpiredReservations).
	p.sweepExpiredReservationsOpportunistic()
	ctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	emails := p.Emails()
	results := make([]AccountQuota, len(emails))
	type miss struct {
		i     int
		svc   *gdrive.Service
		stamp HealthStamp
	}
	var misses []miss
	for i, email := range emails {
		if exclude[email] {
			continue
		}
		svc, stamp := p.ClientByEmailStamped(email)
		if svc == nil {
			continue
		}
		if q, ok := p.quotaCached(stamp); ok {
			results[i] = q
			continue
		}
		misses = append(misses, miss{i, svc, stamp})
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, parallelScanLimit)
	for _, m := range misses {
		wg.Add(1)
		go func(m miss) {
			defer wg.Done()
			if !acquireScanSlot(ctx, sem) {
				return
			}
			defer func() { <-sem }()
			cctx, ccancel := context.WithTimeout(ctx, lookupTimeout)
			defer ccancel()
			results[m.i] = p.quotaFor(cctx, m.stamp, m.svc)
		}(m)
	}
	wg.Wait()

	// chooseBestAccount is pure CPU over the results: run it
	// under quotaMu instead of copying the reserved map.
	p.quotaMu.Lock()
	bestEmail, maxFree := chooseBestAccount(results, p.reserved, 0)
	p.quotaMu.Unlock()
	if bestEmail == "" || maxFree <= 0 {
		return "", 0, ErrStorageFull
	}
	return bestEmail, maxFree, nil
}

// chooseBestAccount picks the account with the most free bytes after
// subtracting in-flight upload reservations. need>0 requires that much room.
func chooseBestAccount(results []AccountQuota, reserved map[string]int64, need int64) (string, int64) {
	bestEmail := ""
	var maxFree int64 = -1
	for _, q := range results {
		if q.Email == "" || q.Free < 0 || q.Health == HealthReconnectRequired {
			continue
		}
		free := q.Free - reserved[q.Email]
		if free < need {
			continue
		}
		if free > maxFree {
			maxFree = free
			bestEmail = q.Email
		}
	}
	return bestEmail, maxFree
}

// (Round 33: the legacy ReserveUpload/ReleaseUpload pair was
// removed — production uploads use the strict UploadReservation
// in accessors.go, and the legacy pair silently succeeded on an
// empty/expired quota cache.)

// quotaInvalidateMark records one coalesced invalidation.
type quotaInvalidateMark struct {
	at  time.Time
	seq uint64
}

// quotaInvalidateCoalesceWindow: repeated invalidation of an
// account with no cached entry and no probe started since the
// last invalidation is redundant — the entry is already gone and
// the generation already bumped past every in-flight probe — so
// concurrent chunked uploads invalidating the same scanned set do
// not each bump the generation (which also discarded unrelated
// accounts' in-flight probe stores).
const quotaInvalidateCoalesceWindow = 2 * time.Second

// InvalidateQuota drops cached quota entries for the named
// accounts so the next upload re-probes Google (used after a
// storageQuotaExceeded upload failure). The generation bump stops
// an in-flight probe from re-caching its stale result over the
// invalidation.
//
// An EMPTY email list is a no-op, not pool-wide: the chunked
// upload retry passes its tried/scanned set, which is empty in
// the common all-cached-full case, and silently widening that to
// every account forced pool-wide re-probes (and detached the
// panel's StorageStatus round) on every such upload. Callers
// that really mean every account use InvalidateQuotaAll.
//
// Per-account invalidation does not detach an in-flight
// StorageStatus round: the round's own probes refresh the quota
// cache, and detaching on every upload refresh/switch amplified
// detached rounds. Account-set changes detach via ClearCaches /
// SetClient / ClearHealth; cap changes via InvalidateQuotaAll.
func (p *Pool) InvalidateQuota(emails ...string) {
	p.invalidateQuota(true, emails...)
}

// bumpBackoffClearGenLocked records an explicit backoff clear
// for email (see quotaBackoffClearGen). Caller holds quotaMu.
func (p *Pool) bumpBackoffClearGenLocked(email string) {
	if p.quotaBackoffClearGen == nil {
		p.quotaBackoffClearGen = map[string]uint64{}
	}
	trimMapSample(p.quotaBackoffClearGen, quotaProbeSeqMax)
	// Monotonic counter, never a per-account increment: an
	// entry evicted by the trim (or reset by a clear) and
	// then re-bumped must not reissue the exact value a
	// pre-trim probe snapshotted, or that probe's backoff
	// write would land after the explicit clear (ABA).
	p.quotaBackoffClearGenCounter++
	p.quotaBackoffClearGen[email] = p.quotaBackoffClearGenCounter
}

// invalidateQuota is InvalidateQuota; clearBackoffEpoch=false
// is HandleAuthError's self-invalidation, which must not stop
// the revoked probe from recording its backoff afterwards.
func (p *Pool) invalidateQuota(clearBackoffEpoch bool, emails ...string) {
	if len(emails) == 0 {
		return
	}
	now := time.Now()
	p.quotaMu.Lock()
	if p.quotaInvalidateAt == nil {
		p.quotaInvalidateAt = map[string]quotaInvalidateMark{}
	}
	// Prune expired coalescing marks (removed accounts otherwise
	// accumulate one entry each forever); only when the map has
	// grown past account scale, so the common path stays O(1).
	if len(p.quotaInvalidateAt) > quotaProbeSeqMax {
		for e, mark := range p.quotaInvalidateAt {
			if now.Sub(mark.at) >= quotaInvalidateCoalesceWindow {
				delete(p.quotaInvalidateAt, e)
			}
		}
		trimMapSample(p.quotaInvalidateAt, quotaProbeSeqMax)
	}
	var changed []string
	for _, e := range emails {
		// Explicit invalidation always clears probe backoff,
		// even when the generation bump below coalesces away:
		// a reconnect (ClearHealth -> InvalidateQuota) must not
		// keep serving the dead grant's backoff row. The
		// clear-generation bump also drops a backoff write
		// from a probe registered before this clear.
		delete(p.quotaBackoff, e)
		if clearBackoffEpoch {
			p.bumpBackoffClearGenLocked(e)
		}
		// Probe sequence snapshot under quotaMu, in the same
		// critical section as the coalescing decision: a probe
		// starting concurrently either registered before this
		// snapshot (seq differs from the mark, invalidation
		// proceeds and bumps past it) or starts after it (its
		// generation snapshot is taken under quotaMu too, so it
		// captures the bumped generation). Snapshotting the
		// sequence under a separate mutex first raced both ways.
		seq := p.quotaProbeSeq[e]
		_, cached := p.quota[e]
		if mark, ok := p.quotaInvalidateAt[e]; ok && !cached &&
			mark.seq == seq && now.Sub(mark.at) < quotaInvalidateCoalesceWindow {
			continue // redundant: already invalidated, nothing re-probed since
		}
		delete(p.quota, e)
		p.quotaInvalidateAt[e] = quotaInvalidateMark{at: now, seq: seq}
		// Per-account generation only: other accounts'
		// in-flight probe stores must survive this
		// invalidation. The probe detach is batched after the
		// loop (one quotaCalls scan, not one per account).
		p.bumpQuotaAcctGenOnlyLocked(e)
		changed = append(changed, e)
	}
	if len(changed) > 0 {
		set := make(map[string]bool, len(changed))
		for _, e := range changed {
			set[e] = true
		}
		p.detachQuotaCallsLocked(set)
	}
	p.quotaMu.Unlock()
	// Mark the in-flight StorageStatus round's rows for these
	// accounts stale (detaching the round on every per-account
	// invalidation amplified detached rounds; serving the rows
	// as fresh hid that they may predate the invalidation).
	p.markStorageStatusStale(changed...)
}

// InvalidateQuotaAll drops every cached quota entry and detaches
// any in-flight StorageStatus round (cap changes embed the old
// effective limit in cached rows and in the round's results).
func (p *Pool) InvalidateQuotaAll() {
	p.quotaMu.Lock()
	p.quotaGen++
	p.quota = make(map[string]quotaEntry)
	for _, call := range p.quotaCalls {
		call.superseded = true // waiters re-probe (see quotaFor)
		if call.cancel != nil {
			call.cancel()
		}
	}
	p.quotaCalls = map[quotaCallKey]*quotaCall{}
	p.quotaBackoff = map[string]quotaBackoffEntry{}
	// Prune per-account bookkeeping for removed accounts. Safe
	// here: the global generation bump above already invalidates
	// every outstanding snapshot, so resetting the per-account
	// generations/sequences/marks cannot resurrect a stale store
	// (sequence values still come from the monotonic counter).
	p.quotaAcctGen = map[string]uint64{}
	p.quotaProbeSeq = map[string]uint64{}
	p.quotaInvalidateAt = map[string]quotaInvalidateMark{}
	// Monotonic-counter values (see bumpBackoffClearGenLocked):
	// resetting cannot resurrect a pre-clear backoff write.
	p.quotaBackoffClearGen = map[string]uint64{}
	p.quotaMu.Unlock()
	p.invalidateStorageStatus()
}

// AdjustQuotaAfterUpload accounts a successful upload against the cached
// quota immediately: without it the cache keeps advertising the pre-upload
// free space for the rest of its TTL and parallel/next uploads overcommit
// the account, failing late at Google. The cached entry's Free/Usage are
// adjusted in place (expiry unchanged); when there is no usable cached
// entry, or the adjustment would drive Free negative (cache was already
// stale), the entry is invalidated so the next upload re-probes. The
// generation bump keeps an in-flight pre-upload probe from overwriting
// the adjustment.
func (p *Pool) AdjustQuotaAfterUpload(email string, bytes int64) {
	if bytes <= 0 {
		return
	}
	p.quotaMu.Lock()
	p.adjustQuotaAfterUploadLocked(email, bytes)
	p.quotaMu.Unlock()
	// Round 33 low: an in-flight StorageStatus round's row for
	// this account predates the adjustment; mark it stale like
	// an invalidation does instead of serving it as fresh.
	p.markStorageStatusStale(email)
}

// adjustQuotaAfterUploadLocked is AdjustQuotaAfterUpload under quotaMu.
func (p *Pool) adjustQuotaAfterUploadLocked(email string, bytes int64) {
	// A completed upload proves the grant works: no backoff,
	// and no backoff write from a probe registered before the
	// adjustment may land after it.
	delete(p.quotaBackoff, email)
	p.bumpBackoffClearGenLocked(email)
	// Per-account generation: an upload adjustment for one
	// account must not discard every other account's in-flight
	// probe store.
	p.bumpQuotaAcctGenLocked(email)
	if p.pendingDeductions == nil {
		p.pendingDeductions = map[string]pendingDeductionList{}
	}
	// Prune expired deductions on append, amortized: this
	// account's expired prefix drops every time (each entry is
	// scanned once as it expires), while the cross-account
	// prune (for removed accounts, which never get a fresh
	// probe to prune themselves) is throttled to once per
	// pendingDeductionPruneInterval — scanning every account's
	// deductions on every upload made a burst of n uploads
	// O(n^2) under quotaMu. Past account scale the full prune
	// runs regardless of the throttle.
	now := time.Now()
	if len(p.pendingDeductions) > quotaProbeSeqMax ||
		now.Sub(p.pendingPruneAt) >= pendingDeductionPruneInterval {
		p.prunePendingDeductionsLocked(now)
	} else {
		p.prunePendingAccountLocked(email, now)
	}
	list := p.pendingDeductions[email]
	list.entries = append(list.entries,
		pendingQuotaDeduction{bytes: bytes, expires: now.Add(pendingQuotaDeductionTTL)})
	list.total = saturatingAddPending(list.total, bytes)
	p.pendingDeductions[email] = list
	hit, ok := p.quota[email]
	if !ok || hit.val.Free < 0 || !now.Before(hit.expires) || hit.val.Free < bytes {
		delete(p.quota, email)
		return
	}
	hit.val.Free -= bytes
	hit.val.Usage += bytes
	p.quota[email] = hit
}
