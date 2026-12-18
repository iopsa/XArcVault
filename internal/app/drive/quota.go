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
		log.Printf("Failed to check quota for %s: %v", email, err)
		q := AccountQuota{Email: email, Limit: 0, Usage: 0, Free: -1, Health: HealthError,
			HealthMessage: "Failed to check quota: " + err.Error()}
		if status, message := p.AccountHealth(email); status == HealthReconnectRequired {
			q.Health, q.HealthMessage = status, message
		} else if !errors.Is(err, context.Canceled) {
			// A cancelled caller says nothing about the account; do not
			// record it as an account error.
			p.markHealthStamp(stamp, HealthError, q.HealthMessage)
		}
		return q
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
	if limit == 0 {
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
	if status, message := p.AccountHealth(email); status == HealthReconnectRequired {
		q2.Health, q2.HealthMessage = status, message
	}
	return q2
}

// quotaErrorTTL caches failed quota probes only briefly: a transient
// error (or a just-reconnected account) must not stay "full/error" for
// the full success TTL and starve uploads.
const quotaErrorTTL = 5 * time.Second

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

const pendingQuotaDeductionTTL = 3 * time.Minute

// applyPendingDeductionsLocked subtracts unexpired pending
// deductions from a freshly probed quota. Caller holds quotaMu.
func (p *Pool) applyPendingDeductionsLocked(email string, val AccountQuota) AccountQuota {
	if val.Free < 0 || len(p.pendingDeductions[email]) == 0 {
		return val
	}
	now := time.Now()
	kept := p.pendingDeductions[email][:0]
	var pending int64
	for _, d := range p.pendingDeductions[email] {
		if now.Before(d.expires) {
			kept = append(kept, d)
			if d.bytes > 0 && pending > (1<<63-1)-d.bytes {
				pending = 1<<63 - 1
			} else {
				pending += d.bytes
			}
		}
	}
	if len(kept) == 0 {
		delete(p.pendingDeductions, email)
	} else {
		p.pendingDeductions[email] = kept
	}
	if pending > 0 {
		val.Free -= pending
		if val.Free < 0 {
			val.Free = 0
		}
		val.Usage += pending
	}
	return val
}

func quotaCacheTTL(q AccountQuota) time.Duration {
	if q.Health != HealthOK || q.Free < 0 {
		return quotaErrorTTL
	}
	return quotaTTL
}

func (p *Pool) quotaGeneration() uint64 {
	p.quotaMu.Lock()
	defer p.quotaMu.Unlock()
	return p.quotaGen
}

// storeQuotaGen caches a probed quota only if the quota generation is
// unchanged since the probe started: an invalidate/adjust/clear racing
// the probe must not be overwritten by its stale result.
func (p *Pool) storeQuotaGen(email string, val AccountQuota, gen uint64) AccountQuota {
	p.quotaMu.Lock()
	defer p.quotaMu.Unlock()
	// Pending completed-upload deductions apply whether or not the
	// probe result is cacheable: the caller must not act on
	// pre-upload free space either.
	val = p.applyPendingDeductionsLocked(email, val)
	if gen != p.quotaGen {
		return val
	}
	if p.quota == nil {
		p.quota = map[string]quotaEntry{}
	}
	p.quota[email] = quotaEntry{val: val, expires: time.Now().Add(quotaCacheTTL(val))}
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
// newer probe has started is dropped. Keyed by pool like the
// nodeMeta side cache, since Pool's fields live in pool.go.
type quotaProbeKey struct {
	pool  *Pool
	email string
}

var (
	quotaProbeMu  sync.Mutex
	quotaProbeSeq = map[quotaProbeKey]uint64{}
)

// beginQuotaProbe registers a probe start for email and returns its
// sequence number.
func (p *Pool) beginQuotaProbe(email string) uint64 {
	quotaProbeMu.Lock()
	defer quotaProbeMu.Unlock()
	key := quotaProbeKey{p, email}
	quotaProbeSeq[key]++
	return quotaProbeSeq[key]
}

// storeQuotaProbe is storeQuotaGen plus the probe-sequence check: a
// probe superseded by a newer probe of the same account must not
// overwrite the newer result.
func (p *Pool) storeQuotaProbe(email string, val AccountQuota, gen, seq uint64) AccountQuota {
	// Hold quotaProbeMu across the store (lock order probeMu ->
	// quotaMu): releasing it between the sequence check and the
	// store would let a newer probe begin AND store in between,
	// and this older result would still overwrite it.
	quotaProbeMu.Lock()
	defer quotaProbeMu.Unlock()
	if seq != quotaProbeSeq[quotaProbeKey{p, email}] {
		// A newer probe started after this one; its result wins for
		// the cache, but this caller still gets pending deductions
		// applied to the value it acts on.
		p.quotaMu.Lock()
		defer p.quotaMu.Unlock()
		return p.applyPendingDeductionsLocked(email, val)
	}
	return p.storeQuotaGen(email, val, gen)
}

// quotaFor returns the cached quota when fresh, otherwise refreshes it.
func (p *Pool) quotaFor(ctx context.Context, stamp HealthStamp, svc *gdrive.Service) AccountQuota {
	email := stamp.Email
	p.quotaMu.Lock()
	hit, ok := p.quota[email]
	gen := p.quotaGen
	p.quotaMu.Unlock()
	if ok && time.Now().Before(hit.expires) {
		return hit.val
	}
	seq := p.beginQuotaProbe(email)
	val := p.CheckAccountQuota(ctx, stamp, svc)
	return p.storeQuotaProbe(email, val, gen, seq)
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
	// rounds probe at once (detached rounds count), and a queued
	// round superseded before it starts probing skips the probe
	// entirely, so an invalidate storm queues at most one real
	// probe round per generation that is still current.
	for attempt := 0; ; attempt++ {
		p.statusMu.Lock()
		if p.statusRoundSem == nil {
			p.statusRoundSem = make(chan struct{}, maxStorageStatusRounds)
		}
		sem := p.statusRoundSem
		if p.statusCall == nil {
			call := &storageStatusCall{done: make(chan struct{}), gen: p.statusGen}
			p.statusCall = call
			go func() {
				sem <- struct{}{}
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
			p.statusMu.Unlock()
			if current {
				return call.results, false
			}
			if attempt >= 4 {
				if call.skipped || call.results == nil {
					// Nothing probed to serve; an empty stale
					// answer beats a nil that the handler
					// would read as caller cancellation.
					return []AccountQuota{}, true
				}
				stale := make([]AccountQuota, len(call.results))
				copy(stale, call.results)
				for i := range stale {
					stale[i].Stale = true
				}
				return stale, true
			}
			// Pool changed mid-round: discard and re-join.
			if ctx.Err() != nil {
				return nil, false
			}
		case <-ctx.Done():
			return nil, false
		}
	}
}

func (p *Pool) storageStatusProbe(ctx context.Context) []AccountQuota {
	emails := p.Emails()
	removable := p.ObservableRemovable()
	results := make([]AccountQuota, len(emails))
	gen := p.quotaGeneration()
	var wg sync.WaitGroup
	sem := make(chan struct{}, parallelScanLimit)
	for i, email := range emails {
		wg.Add(1)
		go func(i int, email string) {
			defer wg.Done()
			if !acquireScanSlot(ctx, sem) {
				results[i] = AccountQuota{Email: email, Free: -1, Health: HealthError,
					Removable:     removable[email],
					HealthMessage: "Quota check timed out."}
				return
			}
			defer func() { <-sem }()
			svc, stamp := p.ClientByEmailStamped(email)
			if svc == nil {
				results[i] = AccountQuota{Email: email, Free: -1, Health: HealthError,
					Removable:     removable[email],
					HealthMessage: "Account client unavailable."}
				return
			}
			// Per-account timeout: one hung account gets an error row,
			// the rest of the round proceeds.
			pctx, cancel := context.WithTimeout(ctx, quotaProbeTimeout)
			seq := p.beginQuotaProbe(email)
			q := p.CheckAccountQuota(pctx, stamp, svc)
			cancel()
			// Feed the upload quota cache so BestUploadAccount does
			// not immediately re-probe what the panel just learned —
			// unless an invalidate/adjust raced this probe, or a
			// newer probe of this account superseded it.
			q = p.storeQuotaProbe(email, q, gen, seq)
			q.Removable = removable[email]
			results[i] = q
		}(i, email)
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
	if p.Size() == 0 {
		return "", 0, ErrPoolEmpty
	}
	ctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	emails := p.Emails()
	results := make([]AccountQuota, len(emails))
	var wg sync.WaitGroup
	sem := make(chan struct{}, parallelScanLimit)
	for i, email := range emails {
		wg.Add(1)
		go func(i int, email string) {
			defer wg.Done()
			if !acquireScanSlot(ctx, sem) {
				return
			}
			defer func() { <-sem }()
			svc, stamp := p.ClientByEmailStamped(email)
			if svc == nil {
				return
			}
			cctx, ccancel := context.WithTimeout(ctx, lookupTimeout)
			defer ccancel()
			results[i] = p.quotaFor(cctx, stamp, svc)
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

// ReserveUpload promises bytes of an account's free space to one in-flight
// upload, so parallel uploads spread across accounts instead of all piling
// onto the same cached quota and failing late at Google. Always pair with
// ReleaseUpload. Returns false when the account no longer has room.
func (p *Pool) ReserveUpload(email string, bytes int64) bool {
	if bytes <= 0 {
		return true
	}
	p.quotaMu.Lock()
	defer p.quotaMu.Unlock()
	if hit, ok := p.quota[email]; ok && hit.val.Free >= 0 &&
		hit.val.Free-p.reserved[email] < bytes {
		return false
	}
	p.reserved[email] += bytes
	return true
}

// ReleaseUpload returns a reservation made by ReserveUpload.
func (p *Pool) ReleaseUpload(email string, bytes int64) {
	if bytes <= 0 {
		return
	}
	p.quotaMu.Lock()
	defer p.quotaMu.Unlock()
	p.reserved[email] -= bytes
	if p.reserved[email] <= 0 {
		delete(p.reserved, email)
	}
}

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
	if len(emails) == 0 {
		return
	}
	p.quotaMu.Lock()
	p.quotaGen++
	for _, e := range emails {
		delete(p.quota, e)
	}
	p.quotaMu.Unlock()
}

// InvalidateQuotaAll drops every cached quota entry and detaches
// any in-flight StorageStatus round (cap changes embed the old
// effective limit in cached rows and in the round's results).
func (p *Pool) InvalidateQuotaAll() {
	p.quotaMu.Lock()
	p.quotaGen++
	p.quota = make(map[string]quotaEntry)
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
	defer p.quotaMu.Unlock()
	p.adjustQuotaAfterUploadLocked(email, bytes)
}

// adjustQuotaAfterUploadLocked is AdjustQuotaAfterUpload under quotaMu.
func (p *Pool) adjustQuotaAfterUploadLocked(email string, bytes int64) {
	p.quotaGen++
	if p.pendingDeductions == nil {
		p.pendingDeductions = map[string][]pendingQuotaDeduction{}
	}
	// Prune expired deductions on append, across accounts:
	// entries for removed accounts otherwise accumulate forever
	// (applyPendingDeductionsLocked only runs on a fresh probe of
	// that same account, which a removed account never gets).
	now := time.Now()
	for acct, list := range p.pendingDeductions {
		kept := list[:0]
		for _, d := range list {
			if now.Before(d.expires) {
				kept = append(kept, d)
			}
		}
		if len(kept) == 0 {
			delete(p.pendingDeductions, acct)
		} else {
			p.pendingDeductions[acct] = kept
		}
	}
	p.pendingDeductions[email] = append(p.pendingDeductions[email],
		pendingQuotaDeduction{bytes: bytes, expires: time.Now().Add(pendingQuotaDeductionTTL)})
	hit, ok := p.quota[email]
	if !ok || hit.val.Free < 0 || !time.Now().Before(hit.expires) || hit.val.Free < bytes {
		delete(p.quota, email)
		return
	}
	hit.val.Free -= bytes
	hit.val.Usage += bytes
	p.quota[email] = hit
}
