package drive

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/googleapi"
)

// Found is the result of a pool-wide file lookup.
type Found struct {
	Service *gdrive.Service
	Email   string
	File    *gdrive.File
	// Stamp is the HealthStamp captured when Service was acquired
	// from the pool snapshot, for HandleAuthError attribution.
	Stamp HealthStamp
}

// lookupTimeout bounds one account's files.get during a pool scan, so a
// single dead/slow account cannot stall the whole lookup (the scan waits
// for every account to classify a miss as definitive or transient).
var lookupTimeout = 15 * time.Second

// scanTimeout bounds a whole pool scan. Per-account lookups already time
// out at lookupTimeout, but with more accounts than parallelScanLimit the
// queued batches could stack several lookupTimeouts; the scan as a whole
// must still answer promptly. A var so tests can shrink it.
var scanTimeout = 30 * time.Second

// FindFile locates a file across the whole pool, parallelized and preferring
// the primary account (parity behavior, achieved faster than the serial loop
// of the original Node version lines 540-556). A short negative cache prevents abuse of the
// 404 fallback path, but only a definitive 404 from EVERY account is
// negative-cached: a transient error (5xx, quota, dead grant, timeout) must
// not make an existing file look missing for the cache TTL.
func (p *Pool) FindFile(ctx context.Context, fileID string) *Found {
	if !isValidDriveIDLocal(fileID) || ctx.Err() != nil {
		return nil
	}
	for attempt := 0; attempt < 3; attempt++ {
		gen := findCacheGeneration()
		if hit, cached := findCacheGetForPool(p, fileID); cached {
			// A clear, or this file's delete, landing while the
			// hit was read invalidates it; re-read once. An
			// unrelated file's delete does not.
			if attempt == 0 && findSnapshotStale(gen, fileID) {
				continue
			}
			if hit != nil && !p.stampCurrent(hit.Stamp) {
				// Found via a grant that has since been
				// reconnected/imported: evict and rescan
				// against the current pool instead of
				// handing out the old grant's client.
				findCacheEvictFound(fileID, hit)
				continue
			}
			return hit // may be nil: cached-missing
		}
		// Singleflight: concurrent lookups of the same file share
		// one pool scan instead of each fanning out to every
		// account. The scan runs detached (scanPool bounds it
		// with scanTimeout); leader/waiters return nil promptly
		// on their own cancellation. Distinct-file scans are
		// semaphore-bounded (see findScanLimit) with caller-side
		// ctx-aware admission, like the ancestry/node families: a
		// cancelled queued leader registers/spawns nothing, and
		// a duplicate that queued behind its own file's leader
		// releases its slot and joins. Scans take no walk/node
		// slot, so they cannot deadlock those families.
		key := findCallKey{pool: p, fileID: fileID}
		findCacheMu.Lock()
		if findCalls == nil {
			findCalls = map[findCallKey]*findCall{}
		}
		call, flying := findCalls[key]
		findCacheMu.Unlock()
		if !flying {
			_, _, findSem := p.sharedSemaphores()
			release, ok := acquireSlot(ctx, findSem)
			if !ok {
				return nil
			}
			findCacheMu.Lock()
			if existing, flying := findCalls[key]; flying {
				findCacheMu.Unlock()
				release()
				call = existing
			} else {
				call = &findCall{done: make(chan struct{})}
				findCalls[key] = call
				// Generation snapshot at registration (see
				// runAncestryWalk): a clear/delete before the
				// goroutine runs must drop this scan's store.
				scanGen := findGenSnapshot{clear: findCacheGen, deletes: findDeletes.counter}
				findCacheMu.Unlock()
				go func() {
					defer release()
					p.runFindScan(ctx, key, call, fileID, scanGen, scanTimeout)
				}()
			}
		}
		select {
		case <-call.done:
			if call.found != nil && !p.stampCurrent(call.found.Stamp) {
				// Grant changed mid-scan: rescan once
				// against the current pool (bounded by
				// the attempt loop).
				findCacheEvictFound(fileID, call.found)
				continue
			}
			return call.found
		case <-ctx.Done():
			return nil
		}
	}
	return nil
}

// findCacheEvictFound drops the cached entry for fileID if it
// still holds found (no tombstone: the file was not deleted,
// its finder grant changed, and the rescan must be able to
// store its fresh verdict).
func findCacheEvictFound(fileID string, found *Found) {
	findCacheMu.Lock()
	if entry, ok := findCache[fileID]; ok && entry.found == found {
		delete(findCache, fileID)
	}
	findCacheMu.Unlock()
}

// findCallKey identifies one in-flight FindFile scan.
type findCallKey struct {
	pool   *Pool
	fileID string
}

type findCall struct {
	done  chan struct{}
	found *Found
}

// runFindScan executes the shared pool scan for one
// singleflight call and publishes its result.
func (p *Pool) runFindScan(ctx context.Context, key findCallKey, call *findCall, fileID string, gen findGenSnapshot, timeout time.Duration) {
	// Per-key sequencing: only the latest-started scan of this
	// file may store, so a slow older scan finishing last cannot
	// overwrite a fresher verdict (e.g. resurrect a cached-missing
	// over a found entry, or vice versa) or reset its TTL.
	seq := beginFindFetch(fileID)
	snap := p.snapshot()
	found, definitiveMissing := p.scanPool(context.WithoutCancel(ctx), snap, "name, mimeType, size, quotaBytesUsed, parents, trashed", fileID, timeout)
	if found != nil {
		findCacheStoreSeqPool(p, fileID, found, false, gen, seq)
	} else if definitiveMissing {
		findCacheStoreSeqPool(p, fileID, nil, true, gen, seq)
	}
	findCacheMu.Lock()
	if findCalls[key] == call {
		delete(findCalls, key)
	}
	call.found = found
	close(call.done)
	findCacheMu.Unlock()
}

// FindFileOwner mirrors findFileOwnerInPool(): only the
// owning account may permanently delete, although every pooled account can
// see shared files. Owners are probed in parallel; owner selection stays
// deterministic (insertion order, primary first). The scan exits early
// once the winning result is determined — a qualifying owner result whose
// earlier accounts have all resolved — cancelling the remaining probes
// instead of waiting for every account (one dead account must not stall
// delete/restore/rename).
func (p *Pool) FindFileOwner(ctx context.Context, fileID string) *Found {
	// Grant change mid-scan voids the result (old grant's
	// client/visibility): rescan once against the current pool.
	for attempt := 0; attempt < 2; attempt++ {
		found := p.findFileOwnerOnce(ctx, fileID)
		if found == nil || p.stampCurrent(found.Stamp) {
			return found
		}
	}
	return nil
}

func (p *Pool) findFileOwnerOnce(ctx context.Context, fileID string) *Found {
	if !isValidDriveIDLocal(fileID) {
		return nil
	}
	snap := p.snapshot()
	// Skip accounts inside their revoked rescan backoff (see
	// auth.go): probing a grant Google already rejected only
	// re-fails slowly on every delete/restore/rename.
	kept := snap.emails[:0]
	for _, email := range snap.emails {
		if !p.revokedBackoffActive(snap.stamps[email]) {
			kept = append(kept, email)
		}
	}
	snap.emails = kept
	ctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	type result struct {
		f     *gdrive.File
		email string
		svc   *gdrive.Service
		stamp HealthStamp
	}
	type outcome struct {
		idx int
		r   *result
	}
	results := make([]*result, len(snap.emails))
	resolved := make([]bool, len(snap.emails))
	outcomes := make(chan outcome, len(snap.emails))
	sem := make(chan struct{}, parallelScanLimit)
	for i, email := range snap.emails {
		svc := snap.clients[email]
		stamp := snap.stamps[email]
		go func(i int, email string, svc *gdrive.Service, stamp HealthStamp) {
			var r *result
			defer func() { outcomes <- outcome{i, r} }()
			if svc == nil {
				return
			}
			if !acquireScanSlot(ctx, sem) {
				return
			}
			defer func() { <-sem }()
			cctx, ccancel := context.WithTimeout(ctx, lookupTimeout)
			defer ccancel()
			f, err := svc.Files.Get(fileID).Fields("name, mimeType, size, quotaBytesUsed, parents, trashed, owners(emailAddress)").SupportsAllDrives(true).Context(cctx).Do()
			if err != nil || f == nil {
				if err != nil && ctx.Err() == nil {
					p.HandleAuthError(stamp, err)
				}
				return
			}
			r = &result{f: f, email: email, svc: svc, stamp: stamp}
		}(i, email, svc, stamp)
	}

	// qualify applies the owner-selection rule to one result: it wins when
	// its account owns the file, or the owner is another pooled account.
	// Every owner entry is considered, not just Owners[0] (round 33
	// low): an empty/foreign first entry must not hide a pooled owner.
	qualify := func(r *result) *Found {
		if r == nil {
			return nil
		}
		acting := NormalizeAccountEmail(r.email)
		var pooledOwner string
		var pooledSvc *gdrive.Service
		var pooledStamp HealthStamp
		for _, o := range r.f.Owners {
			if o == nil {
				continue
			}
			// Drive may report the owner with different casing
			// than the pooled (normalized) account email; compare
			// and look up canonically or the owning account is
			// missed and a mere viewer is returned instead.
			owner := NormalizeAccountEmail(o.EmailAddress)
			if owner == "" {
				continue
			}
			if owner == acting {
				return &Found{Service: r.svc, Email: r.email, File: r.f, Stamp: r.stamp}
			}
			if pooledOwner == "" {
				// Capture service+stamp in ONE lookup
				// (round 34 low): re-looking-up after
				// the loop could return nil if the
				// account was removed meanwhile,
				// handing handlers a Found with a nil
				// Service to panic on.
				if ownerSvc, ownerStamp := p.ClientByEmailStamped(owner); ownerSvc != nil {
					pooledOwner, pooledSvc, pooledStamp = owner, ownerSvc, ownerStamp
				}
			}
		}
		if pooledOwner != "" && pooledSvc != nil {
			return &Found{Service: pooledSvc, Email: pooledOwner, File: r.f, Stamp: pooledStamp}
		}
		return nil
	}
	// Determination is incremental (round 33 low): qualify runs
	// ONCE per result as it arrives (the old determined() rescanned
	// and re-qualified every resolved result per outcome — O(n^2)
	// normalizations and pool lookups per scan), and the winner is
	// final once every account before it has resolved.
	qualified := make([]*Found, len(snap.emails))
	winnerIdx := -1
	var seen *result
	seenIdx := -1
	prefix := 0 // first unresolved index; only advances
	determined := func() (*Found, bool) {
		for prefix < len(results) && resolved[prefix] {
			prefix++
		}
		if winnerIdx >= 0 && prefix > winnerIdx {
			return qualified[winnerIdx], true
		}
		if prefix < len(results) {
			return nil, false
		}
		if seen != nil {
			return &Found{Service: seen.svc, Email: seen.email, File: seen.f, Stamp: seen.stamp}, true
		}
		return nil, true
	}

	remaining := len(snap.emails)
	for remaining > 0 {
		o := <-outcomes
		remaining--
		resolved[o.idx] = true
		results[o.idx] = o.r
		if o.r != nil {
			if seen == nil || o.idx < seenIdx {
				seen, seenIdx = o.r, o.idx
			}
			qualified[o.idx] = qualify(o.r)
			if qualified[o.idx] != nil && (winnerIdx < 0 || o.idx < winnerIdx) {
				winnerIdx = o.idx
			}
		}
		if found, done := determined(); done {
			// Cancel stragglers and drain their outcomes so no
			// goroutine outlives the scan.
			cancel()
			for ; remaining > 0; remaining-- {
				<-outcomes
			}
			return found
		}
	}
	found, _ := determined()
	return found
}

// acquireScanSlot takes a parallel-scan slot or gives up when ctx ends, so
// queued goroutines cannot outlive the request that spawned them.
func acquireScanSlot(ctx context.Context, sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

// poolSnapshot freezes the client map for one parallel scan.
type poolSnapshot struct {
	emails  []string
	clients map[string]*gdrive.Service
	// primary is the configured primary account when it is
	// pooled (and therefore emails[0]); empty otherwise.
	primary string
	// stamps are the HealthStamps captured with the snapshot: every
	// client in the scan is attributed to the grant state at
	// acquisition, even if a reconnect/import lands mid-scan.
	stamps map[string]HealthStamp
}

func (p *Pool) snapshot() poolSnapshot {
	p.mu.RLock()
	// Primary account first for deterministic preference (parity with the
	// sort in findFileInPool).
	primary := p.cfg.PrimaryDownloadAccount()
	emails := make([]string, 0, len(p.emails))
	for _, e := range p.emails {
		if e == primary {
			emails = append(emails, e)
		}
	}
	for _, e := range p.emails {
		if e != primary {
			emails = append(emails, e)
		}
	}
	clients := make(map[string]*gdrive.Service, len(p.clients))
	for k, v := range p.clients {
		clients[k] = v
	}
	// Stamps captured while mu is still held, atomically with the
	// client snapshot: a swap or health clear (both mu.Lock) cannot
	// pair these clients with a later grant's stamp.
	stamps := make(map[string]HealthStamp, len(clients))
	for email := range clients {
		stamps[email] = p.CaptureHealthStamp(email)
	}
	p.mu.RUnlock()
	snap := poolSnapshot{emails: emails, clients: clients, stamps: stamps}
	if primary != "" && len(emails) > 0 && emails[0] == primary {
		snap.primary = primary
	}
	return snap
}

// findPrimaryHedgeDelay is how long scanPool waits for the
// primary account alone before hedging: starting the parallel
// scan of the remaining accounts while the primary probe keeps
// running. A healthy-but-blackholing primary used to serialize
// every non-primary lookup behind its full lookupTimeout
// (15s); with the hedge, a rest-account hit returns after
// ~hedge+probe time. Tradeoff: once the hedge fires, primary
// preference expires — a rest hit that resolves first wins
// even if the primary would have hit later (any account that
// sees the file can serve it; preference is parity, not
// correctness). A var so tests can shrink it.
var findPrimaryHedgeDelay = 2 * time.Second

// scanPool runs files.get against every account and returns
// the first successful hit in snapshot order (primary first,
// subject to the hedge above). definitiveMissing is true only
// when every account answered a definitive 404 (and at least
// one account was asked): any transient failure — including
// an excluded reconnect-required primary — makes the miss
// unproven, so nothing is negative-cached.
//
// The primary is probed first alone (it owns most files: one
// Drive call instead of one per account); if it has not
// resolved within findPrimaryHedgeDelay, the remaining
// accounts are probed in parallel while it keeps running.
// Early exit: once the winner is determined, remaining probes
// are cancelled via the scan context (their outcomes land in
// the buffered channel, so no goroutine blocks or outlives
// its probe timeout). The whole scan is bounded by timeout.
func (p *Pool) scanPool(ctx context.Context, snap poolSnapshot, fields googleapi.Field, fileID string, timeout time.Duration) (*Found, bool) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	primaryDefinitive := true
	rest := snap.emails
	// Unhealthy primary: probing it alone first serializes the
	// whole scan behind a dead/slow account (a revoked primary
	// burned the full lookupTimeout before the parallel scan
	// even started, on every non-primary file). A reconnect-
	// required primary is excluded entirely only while its
	// revoked rescan backoff is active (its grant was just
	// rejected; the miss is then not definitive, so nothing is
	// negative-cached); once the backoff expires it joins the
	// parallel scan last like a merely error-marked primary,
	// so a grant fixed outside the reconnect flow is re-probed
	// instead of excluded forever, and its slowness still
	// cannot block winner determination for healthy accounts.
	if snap.primary != "" && len(snap.emails) > 1 {
		if status, _ := p.AccountHealth(snap.primary); status == HealthReconnectRequired &&
			p.revokedBackoffActive(snap.stamps[snap.primary]) {
			primaryDefinitive = false
			rest = snap.emails[1:]
			snap.primary = ""
		} else if status != HealthOK {
			rest = append(append([]string{}, snap.emails[1:]...), snap.primary)
			snap.primary = ""
		}
	}
	primaryEmail := ""
	if snap.primary != "" && len(snap.emails) > 1 {
		primaryEmail = snap.emails[0]
		rest = snap.emails[1:]
	}
	// Skip rest accounts inside their revoked rescan backoff
	// (see auth.go), like the reconnect-required primary
	// above: re-probing a dead grant on every lookup only
	// re-fails slowly and re-reports the same revoked error.
	// The miss is then not definitive, so nothing is
	// negative-cached on the dead account's behalf.
	{
		kept := make([]string, 0, len(rest))
		for _, email := range rest {
			if p.revokedBackoffActive(snap.stamps[email]) {
				primaryDefinitive = false
				continue
			}
			kept = append(kept, email)
		}
		rest = kept
	}

	type outcome struct {
		idx        int // rest index; -1 for the primary
		found      *Found
		definitive bool
	}
	outcomes := make(chan outcome, len(rest)+1)
	probe := func(idx int, email string) {
		o := outcome{idx: idx}
		defer func() { outcomes <- o }()
		svc, stamp := snap.clients[email], snap.stamps[email]
		if svc == nil {
			return
		}
		cctx, ccancel := context.WithTimeout(ctx, lookupTimeout)
		defer ccancel()
		f, err := svc.Files.Get(fileID).Fields(fields).SupportsAllDrives(true).Context(cctx).Do()
		if err != nil || f == nil {
			if err != nil {
				if ctx.Err() == nil {
					p.HandleAuthError(stamp, err)
				}
				o.definitive = isDefinitiveNotFound(err)
			}
			return
		}
		o.found = &Found{Service: svc, Email: email, File: f, Stamp: stamp}
	}
	sem := make(chan struct{}, parallelScanLimit)
	launchRest := func() {
		for idx, email := range rest {
			go func(idx int, email string) {
				if !acquireScanSlot(ctx, sem) {
					outcomes <- outcome{idx: idx}
					return
				}
				defer func() { <-sem }()
				probe(idx, email)
			}(idx, email)
		}
	}

	primaryResolved := primaryEmail == ""
	primaryFound := (*Found)(nil)
	restLaunched := false
	hedgeFired := false
	var hedgeTimer *time.Timer
	var hedgeC <-chan time.Time
	if primaryEmail != "" && snap.clients[primaryEmail] != nil {
		go probe(-1, primaryEmail)
		hedgeTimer = time.NewTimer(findPrimaryHedgeDelay)
		hedgeC = hedgeTimer.C
		defer hedgeTimer.Stop()
	} else {
		if primaryEmail != "" {
			// No client for the primary: miss is not definitive.
			primaryDefinitive = false
			primaryResolved = true
		}
		launchRest()
		restLaunched = true
	}

	hits := make([]*Found, len(rest))
	definitive := make([]bool, len(rest))
	resolved := make([]bool, len(rest))
	restRemaining := len(rest)
	for {
		// Winner determined? Primary hit wins outright; a rest
		// hit wins once every earlier rest account resolved
		// and the primary resolved or the hedge expired its
		// preference.
		if primaryFound != nil {
			return primaryFound, false
		}
		if primaryResolved || hedgeFired {
			for i, h := range hits {
				if !resolved[i] {
					break
				}
				if h != nil {
					return h, false
				}
			}
		}
		if restLaunched && restRemaining == 0 && primaryResolved {
			if len(snap.emails) == 0 || !primaryDefinitive {
				return nil, false
			}
			for _, d := range definitive {
				if !d {
					return nil, false
				}
			}
			return nil, true
		}
		select {
		case <-hedgeC:
			hedgeFired = true
			hedgeC = nil
			if !restLaunched {
				launchRest()
				restLaunched = true
			}
		case o := <-outcomes:
			if o.idx < 0 {
				primaryResolved = true
				primaryFound = o.found
				// Monotonic: a skipped revoked-backoff rest
				// account already cleared primaryDefinitive
				// above; the primary's own definitive 404
				// must not overwrite that back to true, or
				// the miss would be negative-cached despite
				// an account never being asked.
				primaryDefinitive = primaryDefinitive && o.definitive
				if primaryFound == nil && !restLaunched {
					// Primary missed fast: fan out now, no
					// need to wait for the hedge.
					launchRest()
					restLaunched = true
				}
			} else {
				restRemaining--
				resolved[o.idx] = true
				hits[o.idx] = o.found
				definitive[o.idx] = o.definitive
			}
		}
	}
}

// isDefinitiveNotFound reports whether err is Drive's definitive "no such
// file (for this account)" answer. Everything else — 401/403 auth or quota,
// 429, 5xx, network/timeout — is transient and must not be negative-cached.
func isDefinitiveNotFound(err error) bool {
	var gerr *googleapi.Error
	if errors.As(err, &gerr) {
		return gerr.Code == http.StatusNotFound
	}
	return false
}

// findCache stores resolved lookups with a short TTL. findCacheGen is the
// CLEAR generation (ClearFindCache); deletes scope per file via
// findDeletes tombstones. A scan stores its result only if no clear
// raced it and its file was not deleted since it started, so a
// clear/delete racing an in-flight scan cannot be undone by that
// scan's stale verdict — without dropping unrelated files' stores.
// findCacheSeq additionally sequences overlapping scans of the same
// file by start order (see beginAncestryFetch): the generation alone
// cannot order two scans that both started after the last clear.
var (
	findCacheMu         sync.Mutex
	findCache           = map[string]findCacheEntry{}
	findCacheGen        uint64
	findCacheSeq        = map[string]uint64{}
	findCacheSeqCounter uint64
	findDeletes         deleteTombstones[string]
	findCalls           = map[findCallKey]*findCall{}
)

// findGenSnapshot is ancestryGenSnapshot for the find cache.
type findGenSnapshot struct {
	clear   uint64
	deletes uint64
}

// findSnapshotStale reports whether a clear landed since gen,
// or fileID was deleted since gen.
func findSnapshotStale(gen findGenSnapshot, fileID string) bool {
	findCacheMu.Lock()
	defer findCacheMu.Unlock()
	return gen.clear != findCacheGen || findDeletes.deletedAfter(fileID, gen.deletes)
}

const findTTL = int64(30) // seconds; positive entries refresh via meta cache anyway

type findCacheEntry struct {
	found   *Found
	missing bool
	expires int64
	// pool is the pool whose scan produced this verdict (round
	// 33 low): the cache map is package-wide, but a verdict from
	// another pool (different account set/grants) must never
	// answer this pool's lookup — a cached-missing especially.
	// nil only for entries seeded without a pool (tests).
	pool *Pool
}

func findCacheGeneration() findGenSnapshot {
	findCacheMu.Lock()
	defer findCacheMu.Unlock()
	return findGenSnapshot{clear: findCacheGen, deletes: findDeletes.counter}
}

// findCacheGet returns (found, true) on a cache hit — found is nil for a
// cached-missing entry — and (nil, false) when there is no usable entry.
func findCacheGet(fileID string) (*Found, bool) {
	return findCacheGetForPool(nil, fileID)
}

// findCacheGetForPool is findCacheGet scoped to one pool: an
// entry produced by a different pool is a miss (and is evicted
// only when it is expired — the other pool may still use it;
// the next store from either pool replaces it).
func findCacheGetForPool(pool *Pool, fileID string) (*Found, bool) {
	findCacheMu.Lock()
	defer findCacheMu.Unlock()
	now := time.Now()
	findDeletes.maybePruneLocked(now)
	hit, ok := findCache[fileID]
	if !ok || now.Unix() > hit.expires {
		delete(findCache, fileID)
		return nil, false
	}
	if pool != nil && hit.pool != nil && hit.pool != pool {
		return nil, false
	}
	if hit.missing {
		return nil, true
	}
	return hit.found, true
}

func findCacheStore(fileID string, found *Found) {
	findCacheStoreGen(fileID, found, false, findCacheGeneration())
}

func findCacheStoreMissing(fileID string) {
	findCacheStoreGen(fileID, nil, true, findCacheGeneration())
}

// FindCacheDelete drops cached lookup state for one file. Called after a
// successful delete so a just-removed file cannot be served from the 30s
// lookup cache (Node answers 404 immediately; parity requires the same).
// The per-file tombstone stops an in-flight scan of THIS file
// from resurrecting it (and detaches its singleflight call so
// new lookups rescan), without invalidating unrelated scans.
func FindCacheDelete(fileID string) {
	findCacheMu.Lock()
	delete(findCache, fileID)
	delete(findCacheSeq, fileID)
	for key := range findCalls {
		if key.fileID == fileID {
			delete(findCalls, key)
		}
	}
	findDeletes.mark(fileID)
	findCacheMu.Unlock()
}

// beginFindFetch registers a pool scan for fileID and returns its
// per-key sequence number.
func beginFindFetch(fileID string) uint64 {
	findCacheMu.Lock()
	defer findCacheMu.Unlock()
	return nextFindSeqLocked(fileID)
}

// nextFindSeqLocked issues the next sequence for fileID. Caller
// holds findCacheMu. Sequence numbers come from one monotonic
// counter, so evicting entries (size cap / clear) only invalidates
// in-flight stores, never resurrects a stale one.
func nextFindSeqLocked(fileID string) uint64 {
	trimMapSample(findCacheSeq, metaMaxSize)
	findCacheSeqCounter++
	findCacheSeq[fileID] = findCacheSeqCounter
	return findCacheSeqCounter
}

// findCacheStoreGen stores a verdict only if no clear/delete raced
// the scan. A direct store supersedes any in-flight scan of the
// same file.
func findCacheStoreGen(fileID string, found *Found, missing bool, gen findGenSnapshot) {
	findCacheMu.Lock()
	defer findCacheMu.Unlock()
	if gen.clear != findCacheGen || findDeletes.deletedAfter(fileID, gen.deletes) {
		return // cleared, or this file deleted, while the scan ran
	}
	nextFindSeqLocked(fileID)
	storeFindLocked(fileID, found, missing)
}

// findCacheStoreSeq is findCacheStoreGen plus the per-key sequence
// check: a scan superseded by a newer scan of the same file must
// not store.
func findCacheStoreSeq(fileID string, found *Found, missing bool, gen findGenSnapshot, seq uint64) {
	findCacheStoreSeqPool(nil, fileID, found, missing, gen, seq)
}

func findCacheStoreSeqPool(pool *Pool, fileID string, found *Found, missing bool, gen findGenSnapshot, seq uint64) {
	findCacheMu.Lock()
	defer findCacheMu.Unlock()
	if gen.clear != findCacheGen || seq != findCacheSeq[fileID] || findDeletes.deletedAfter(fileID, gen.deletes) {
		return
	}
	storeFindLockedPool(pool, fileID, found, missing)
}

// storeFindLocked writes the entry. Caller holds findCacheMu and
// has already validated gen/seq.
func storeFindLocked(fileID string, found *Found, missing bool) {
	storeFindLockedPool(nil, fileID, found, missing)
}

func storeFindLockedPool(pool *Pool, fileID string, found *Found, missing bool) {
	if _, exists := findCache[fileID]; !exists {
		trimCacheMap(findCache, metaMaxSize, func(e findCacheEntry, now time.Time) bool {
			return now.Unix() > e.expires
		})
	}
	findCache[fileID] = findCacheEntry{
		found:   found,
		missing: missing,
		expires: nowSec() + findTTL,
		pool:    pool,
	}
}

// nowSec is the wall clock in whole seconds for the find cache.
func nowSec() int64 { return time.Now().Unix() }
