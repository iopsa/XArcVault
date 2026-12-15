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
}

// lookupTimeout bounds one account's files.get during a pool scan, so a
// single dead/slow account cannot stall the whole lookup (the scan waits
// for every account to classify a miss as definitive or transient).
var lookupTimeout = 15 * time.Second

// FindFile locates a file across the whole pool, parallelized and preferring
// the primary account (parity behavior, achieved faster than the serial loop
// of the original Node version lines 540-556). A short negative cache prevents abuse of the
// 404 fallback path, but only a definitive 404 from EVERY account is
// negative-cached: a transient error (5xx, quota, dead grant, timeout) must
// not make an existing file look missing for the cache TTL.
func (p *Pool) FindFile(ctx context.Context, fileID string) *Found {
	if !isValidDriveIDLocal(fileID) {
		return nil
	}
	if hit, cached := findCacheGet(fileID); cached {
		return hit // may be nil: cached-missing
	}
	gen := findCacheGeneration()
	snap := p.snapshot()
	found, definitiveMissing := p.scanPool(ctx, snap, "name, mimeType, size, parents, trashed", fileID)
	if found != nil {
		findCacheStoreGen(fileID, found, false, gen)
	} else if definitiveMissing {
		findCacheStoreGen(fileID, nil, true, gen)
	}
	return found
}

// FindFileOwner mirrors findFileOwnerInPool(): only the
// owning account may permanently delete, although every pooled account can
// see shared files. Owners are probed in parallel; owner selection stays
// deterministic (insertion order, primary first).
func (p *Pool) FindFileOwner(ctx context.Context, fileID string) *Found {
	if !isValidDriveIDLocal(fileID) {
		return nil
	}
	snap := p.snapshot()
	type result struct {
		f     *gdrive.File
		email string
		svc   *gdrive.Service
	}
	results := make([]*result, len(snap.emails))
	var wg sync.WaitGroup
	sem := make(chan struct{}, parallelScanLimit)
	for i, email := range snap.emails {
		svc := snap.clients[email]
		wg.Add(1)
		go func(i int, email string, svc *gdrive.Service) {
			defer wg.Done()
			if !acquireScanSlot(ctx, sem) {
				return
			}
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, lookupTimeout)
			defer cancel()
			f, err := svc.Files.Get(fileID).Fields("name, mimeType, size, parents, trashed, owners(emailAddress)").Context(cctx).Do()
			if err != nil || f == nil {
				if err != nil {
					p.HandleAuthError(email, err)
				}
				return
			}
			results[i] = &result{f: f, email: email, svc: svc}
		}(i, email, svc)
	}
	wg.Wait()

	var seen *result
	for _, r := range results {
		if r == nil {
			continue
		}
		if seen == nil {
			seen = r
		}
		owner := ""
		if len(r.f.Owners) > 0 && r.f.Owners[0] != nil {
			owner = r.f.Owners[0].EmailAddress
		}
		if owner != "" && owner == r.email {
			return &Found{Service: r.svc, Email: r.email, File: r.f}
		}
		if owner != "" {
			if ownerSvc := p.ClientByEmail(owner); ownerSvc != nil {
				return &Found{Service: ownerSvc, Email: owner, File: r.f}
			}
		}
	}
	if seen != nil {
		return &Found{Service: seen.svc, Email: seen.email, File: seen.f}
	}
	return nil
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
}

func (p *Pool) snapshot() poolSnapshot {
	p.mu.RLock()
	defer p.mu.RUnlock()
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
	return poolSnapshot{emails: emails, clients: clients}
}

// scanPool runs files.get against every account in parallel and returns the
// first successful hit in snapshot order (primary first). definitiveMissing
// is true only when every account answered a definitive 404 (and at least
// one account was asked): any transient failure makes the miss unproven.
func (p *Pool) scanPool(ctx context.Context, snap poolSnapshot, fields googleapi.Field, fileID string) (*Found, bool) {
	hits := make([](*Found), len(snap.emails))
	definitive := make([]bool, len(snap.emails))
	var wg sync.WaitGroup
	sem := make(chan struct{}, parallelScanLimit)
	for idx, email := range snap.emails {
		svc := snap.clients[email]
		wg.Add(1)
		go func(idx int, email string, svc *gdrive.Service) {
			defer wg.Done()
			if !acquireScanSlot(ctx, sem) {
				return
			}
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, lookupTimeout)
			defer cancel()
			f, err := svc.Files.Get(fileID).Fields(fields).Context(cctx).Do()
			if err != nil || f == nil {
				if err != nil {
					p.HandleAuthError(email, err)
					definitive[idx] = isDefinitiveNotFound(err)
				}
				return
			}
			hits[idx] = &Found{Service: svc, Email: email, File: f}
		}(idx, email, svc)
	}
	wg.Wait()
	for _, h := range hits {
		if h != nil {
			return h, false
		}
	}
	if len(snap.emails) == 0 {
		return nil, false
	}
	for _, d := range definitive {
		if !d {
			return nil, false
		}
	}
	return nil, true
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

// findCache stores resolved lookups with a short TTL. findCacheGen is bumped
// by ClearFindCache/FindCacheDelete; a scan stores its result only if the
// generation is unchanged since the scan started, so a clear/delete racing
// an in-flight scan cannot be undone by that scan's stale verdict.
var (
	findCacheMu  sync.Mutex
	findCache    = map[string]findCacheEntry{}
	findCacheGen uint64
)

const findTTL = int64(30) // seconds; positive entries refresh via meta cache anyway

type findCacheEntry struct {
	found   *Found
	missing bool
	expires int64
}

func findCacheGeneration() uint64 {
	findCacheMu.Lock()
	defer findCacheMu.Unlock()
	return findCacheGen
}

// findCacheGet returns (found, true) on a cache hit — found is nil for a
// cached-missing entry — and (nil, false) when there is no usable entry.
func findCacheGet(fileID string) (*Found, bool) {
	findCacheMu.Lock()
	defer findCacheMu.Unlock()
	hit, ok := findCache[fileID]
	if !ok || nowSec() > hit.expires {
		delete(findCache, fileID)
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
// The generation bump also stops an in-flight scan from resurrecting it.
func FindCacheDelete(fileID string) {
	findCacheMu.Lock()
	delete(findCache, fileID)
	findCacheGen++
	findCacheMu.Unlock()
}

func findCacheStoreGen(fileID string, found *Found, missing bool, gen uint64) {
	findCacheMu.Lock()
	defer findCacheMu.Unlock()
	if gen != findCacheGen {
		return // cleared/deleted while the scan ran; verdict is stale
	}
	if len(findCache) > metaMaxSize {
		findCache = map[string]findCacheEntry{}
	}
	findCache[fileID] = findCacheEntry{
		found:   found,
		missing: missing,
		expires: nowSec() + findTTL,
	}
}

// nowSec is the wall clock in whole seconds for the find cache.
func nowSec() int64 { return time.Now().Unix() }
