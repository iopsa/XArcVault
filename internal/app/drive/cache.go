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

// IsWithinArchiveRoot mirrors isWithinArchiveRoot() the original implementation,
// honoring the subtree constraint with a TTL cache. Google errors are treated
// as "outside the archive", exactly like the catch fallback in the original Node version.
func (p *Pool) IsWithinArchiveRoot(ctx context.Context, svc *gdrive.Service, id, email string) bool {
	root := p.cfg.RootFolderID()
	if !isValidDriveIDLocal(id) || len(id) > 256 {
		return false
	}
	if id == root {
		return true
	}
	if cached, ok := p.ancestryGet(id); ok {
		return cached
	}

	visited := make([]string, 0, 8)
	markAll := func(allowed bool) {
		for _, v := range visited {
			p.ancestrySet(v, allowed)
		}
	}
	current := id
	for depth := 0; depth < ancestryMaxDepth; depth++ {
		if current == root {
			markAll(true)
			return true
		}
		if cached, ok := p.ancestryGet(current); ok {
			markAll(cached)
			return cached
		}
		parents, err := p.cachedParents(ctx, svc, current, email)
		if err != nil || len(parents) == 0 {
			// Invisible to this account -> outside the archive.
			p.ancestrySet(current, false)
			markAll(false)
			return false
		}
		for _, parent := range parents {
			if parent == root {
				p.ancestrySet(current, true)
				markAll(true)
				return true
			}
		}
		visited = append(visited, current)
		current = parents[0]
	}
	markAll(false)
	return false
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
