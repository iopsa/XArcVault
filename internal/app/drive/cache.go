package drive

import (
	"context"
	"time"

	gdrive "google.golang.org/api/drive/v3"
)

// --- ancestry cache (implements lines 469-487) ---

func (p *Pool) ancestryGet(id string) (bool, bool) {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	hit, ok := p.ancestry[id]
	if !ok {
		return false, false
	}
	if time.Now().After(hit.expires) {
		delete(p.ancestry, id)
		return false, false
	}
	return hit.allowed, true
}

func (p *Pool) ancestrySet(id string, allowed bool) {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	// Random outside IDs must not balloon the cache (compatibility).
	if len(p.ancestry) > ancestryMaxSize {
		p.ancestry = make(map[string]ancestryEntry)
	}
	p.ancestry[id] = ancestryEntry{allowed: allowed, expires: time.Now().Add(ancestryTTL)}
}

// AncestryDelete removes one cached verdict (used after delete).
func (p *Pool) AncestryDelete(id string) {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	delete(p.ancestry, id)
}

// MarkInArchive pre-seeds an uploaded file as inside the archive
// (mirrors ancestryCacheSet(driveRes.data.id, true) on upload success).
func (p *Pool) MarkInArchive(id string) {
	p.ancestrySet(id, true)
}

// --- parents metadata cache ( Improvement over the original Node version: one files.get for
// both ancestry walk and metadata reuse) ---

func (p *Pool) metaGet(id string) ([]string, bool) {
	p.metaMu.Lock()
	defer p.metaMu.Unlock()
	hit, ok := p.meta[id]
	if !ok {
		return nil, false
	}
	if time.Now().After(hit.expires) {
		delete(p.meta, id)
		return nil, false
	}
	return hit.parents, true
}

func (p *Pool) metaSet(id string, parents []string) {
	p.metaMu.Lock()
	defer p.metaMu.Unlock()
	if len(p.meta) > metaMaxSize {
		p.meta = make(map[string]metaEntry)
	}
	p.meta[id] = metaEntry{parents: parents, expires: time.Now().Add(metaTTL)}
}

// MetaDelete drops the cached parents of a deleted file.
func (p *Pool) MetaDelete(id string) {
	p.metaMu.Lock()
	defer p.metaMu.Unlock()
	delete(p.meta, id)
}

// ClearCaches drops every pool cache (ancestry verdicts, parents metadata,
// quotas) plus the package-wide lookup cache. Called after the archive root
// folder changes so stale verdicts never leak across roots.
func (p *Pool) ClearCaches() {
	p.ancestryMu.Lock()
	p.ancestry = make(map[string]ancestryEntry)
	p.ancestryMu.Unlock()

	p.metaMu.Lock()
	p.meta = make(map[string]metaEntry)
	p.metaMu.Unlock()

	p.quotaMu.Lock()
	p.quota = make(map[string]quotaEntry)
	p.quotaMu.Unlock()

	ClearFindCache()
}

// ClearFindCache resets the package-wide file lookup cache.
func ClearFindCache() {
	findCacheMu.Lock()
	findCache = map[string]findCacheEntry{}
	findCacheMu.Unlock()
}

// cachedParents fetches & caches the parents of a file via one account.
func (p *Pool) cachedParents(ctx context.Context, svc *gdrive.Service, id, email string) ([]string, error) {
	if hit, ok := p.metaGet(id); ok {
		return hit, nil
	}
	f, err := svc.Files.Get(id).Fields("parents").Context(ctx).Do()
	if err != nil {
		p.HandleAuthError(email, err)
		return nil, err
	}
	p.metaSet(id, f.Parents)
	return f.Parents, nil
}

// IsWithinArchiveRoot reports whether id is inside the archive subtree,
// following ALL parents (multi-parent files) with a TTL cache. A verdict is
// only cached when it is certain: Google errors yield false for this call
// but are never cached, so a transient failure or a dead account cannot
// poison the verdict for the whole TTL.
func (p *Pool) IsWithinArchiveRoot(ctx context.Context, svc *gdrive.Service, id, email string) bool {
	root := p.cfg.RootFolderID()
	if !isValidDriveIDLocal(id) || len(id) > 256 {
		return false
	}
	allowed, _ := p.withinRoot(ctx, svc, id, email, root, 0, map[string]bool{})
	return allowed
}

// withinRoot returns (allowed, certain). certain=false means an error or
// the depth limit prevented a definitive verdict; such results are not
// cached.
func (p *Pool) withinRoot(ctx context.Context, svc *gdrive.Service, id, email, root string, depth int, visiting map[string]bool) (bool, bool) {
	if id == root {
		return true, true
	}
	if cached, ok := p.ancestryGet(id); ok {
		return cached, true
	}
	if depth >= ancestryMaxDepth || visiting[id] {
		return false, false
	}
	visiting[id] = true
	defer delete(visiting, id)
	parents, err := p.cachedParents(ctx, svc, id, email)
	if err != nil {
		return false, false
	}
	if len(parents) == 0 {
		p.ancestrySet(id, false)
		return false, true
	}
	certain := true
	for _, parent := range parents {
		allowed, ok := p.withinRoot(ctx, svc, parent, email, root, depth+1, visiting)
		if allowed {
			p.ancestrySet(id, true)
			return true, true
		}
		if !ok {
			certain = false
		}
	}
	if certain {
		p.ancestrySet(id, false)
	}
	return false, certain
}

func isValidDriveIDLocal(id string) bool {
	if id == "" || len(id) > 256 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}
