package drive

import (
	"context"
	"errors"
	"sync"
	"time"

	gdrive "google.golang.org/api/drive/v3"
)

// FolderMimeType is Drive's folder mime type.
const FolderMimeType = "application/vnd.google-apps.folder"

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
	gen := p.ancestryGen
	p.ancestryMu.Unlock()
	p.ancestrySetGen(id, allowed, gen)
}

// ancestryGeneration snapshots the ancestry cache generation.
func (p *Pool) ancestryGeneration() uint64 {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	return p.ancestryGen
}

// ancestrySetGen stores a verdict only if no clear/delete raced the walk
// that computed it (generation unchanged since the walk started).
func (p *Pool) ancestrySetGen(id string, allowed bool, gen uint64) {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	if gen != p.ancestryGen {
		return
	}
	if p.ancestry == nil {
		p.ancestry = make(map[string]ancestryEntry)
	}
	// Random outside IDs must not balloon the cache (compatibility).
	if len(p.ancestry) > ancestryMaxSize {
		p.ancestry = make(map[string]ancestryEntry)
	}
	p.ancestry[id] = ancestryEntry{allowed: allowed, expires: time.Now().Add(ancestryTTL)}
}

// AncestryDelete removes one cached verdict (used after delete) and bumps
// the generation so an in-flight walk cannot resurrect it.
func (p *Pool) AncestryDelete(id string) {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	delete(p.ancestry, id)
	p.ancestryGen++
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

func (p *Pool) metaGeneration() uint64 {
	p.metaMu.Lock()
	defer p.metaMu.Unlock()
	return p.metaGen
}

// metaSetGen stores parents only if the meta generation is unchanged
// since the fetch started (no clear/delete raced it).
func (p *Pool) metaSetGen(id string, parents []string, gen uint64) {
	p.metaMu.Lock()
	defer p.metaMu.Unlock()
	if gen != p.metaGen {
		return
	}
	if p.meta == nil {
		p.meta = make(map[string]metaEntry)
	}
	if len(p.meta) > metaMaxSize {
		p.meta = make(map[string]metaEntry)
	}
	p.meta[id] = metaEntry{parents: parents, expires: time.Now().Add(metaTTL)}
}

// MetaDelete drops the cached parents of a deleted file and bumps the
// generation so an in-flight fetch cannot resurrect them.
func (p *Pool) MetaDelete(id string) {
	p.metaMu.Lock()
	delete(p.meta, id)
	p.metaGen++
	p.metaMu.Unlock()
	nodeMetaDelete(p, id)
}

// ClearCaches drops every pool cache (ancestry verdicts, parents metadata,
// quotas) plus the package-wide lookup cache. Called after the archive root
// folder changes so stale verdicts never leak across roots.
func (p *Pool) ClearCaches() {
	p.ancestryMu.Lock()
	p.ancestry = make(map[string]ancestryEntry)
	p.ancestryGen++
	p.ancestryMu.Unlock()

	p.metaMu.Lock()
	p.meta = make(map[string]metaEntry)
	p.metaGen++
	p.metaMu.Unlock()

	p.quotaMu.Lock()
	p.quota = make(map[string]quotaEntry)
	p.quotaGen++
	p.quotaMu.Unlock()

	nodeMetaClearPool(p)
	ClearFindCache()
}

// ClearFindCache resets the package-wide file lookup cache and bumps its
// generation, so a pool scan that started before the clear cannot store a
// verdict computed against the old pool/root afterwards.
func ClearFindCache() {
	findCacheMu.Lock()
	findCache = map[string]findCacheEntry{}
	findCacheGen++
	findCacheMu.Unlock()
}

// --- node metadata (parents + trashed + mimeType) ---
//
// The parents-only metaEntry lives in pool.go; trashed/mimeType ride in this
// side cache with a shorter TTL so a file trashed (or restored) outside the
// panel is noticed within nodeMetaTTL instead of the full ancestry TTL.

const nodeMetaTTL = 30 * time.Second

type nodeMeta struct {
	parents []string
	trashed bool
	mime    string
	expires time.Time
}

type nodeMetaKey struct {
	pool *Pool
	id   string
}

var (
	nodeMetaMu    sync.Mutex
	nodeMetaCache = map[nodeMetaKey]nodeMeta{}
	// nodeMetaGen is the per-pool generation for the side cache, bumped
	// by every delete/clear so in-flight fetches cannot store stale nodes.
	nodeMetaGen = map[*Pool]uint64{}
)

func nodeMetaGeneration(p *Pool) uint64 {
	nodeMetaMu.Lock()
	defer nodeMetaMu.Unlock()
	return nodeMetaGen[p]
}

func nodeMetaGet(p *Pool, id string) (nodeMeta, bool) {
	nodeMetaMu.Lock()
	defer nodeMetaMu.Unlock()
	hit, ok := nodeMetaCache[nodeMetaKey{p, id}]
	if !ok || time.Now().After(hit.expires) {
		delete(nodeMetaCache, nodeMetaKey{p, id})
		return nodeMeta{}, false
	}
	return hit, true
}

// nodeMetaSetGen stores a node only if the pool's nodeMeta generation is
// unchanged since the fetch started.
func nodeMetaSetGen(p *Pool, id string, m nodeMeta, gen uint64) {
	nodeMetaMu.Lock()
	defer nodeMetaMu.Unlock()
	if gen != nodeMetaGen[p] {
		return
	}
	if len(nodeMetaCache) > metaMaxSize {
		nodeMetaCache = map[nodeMetaKey]nodeMeta{}
	}
	m.expires = time.Now().Add(nodeMetaTTL)
	nodeMetaCache[nodeMetaKey{p, id}] = m
}

func nodeMetaDelete(p *Pool, id string) {
	nodeMetaMu.Lock()
	delete(nodeMetaCache, nodeMetaKey{p, id})
	nodeMetaGen[p]++
	nodeMetaMu.Unlock()
}

func nodeMetaClearPool(p *Pool) {
	nodeMetaMu.Lock()
	for k := range nodeMetaCache {
		if k.pool == p {
			delete(nodeMetaCache, k)
		}
	}
	nodeMetaGen[p]++
	nodeMetaMu.Unlock()
}

// cachedNode fetches & caches parents/trashed/mimeType of a file via one
// account. The per-account lookup deadline applies here too: an ancestry
// walk must not hang on one dead account.
func (p *Pool) cachedNode(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) (nodeMeta, error) {
	return p.cachedNodeMode(ctx, svc, id, stamp, false)
}

// cachedNodeMode is cachedNode with an optional fresh read: fresh
// bypasses the nodeMeta cache (the fetched node still refreshes it),
// for checks that must not act on a verdict cached before a wait —
// e.g. CreateFolder re-verifying its destination after acquiring the
// find-or-create slot, when the folder may have been trashed/moved
// while queued.
func (p *Pool) cachedNodeMode(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp, fresh bool) (nodeMeta, error) {
	if !fresh {
		if hit, ok := nodeMetaGet(p, id); ok {
			return hit, nil
		}
	}
	metaGen := p.metaGeneration()
	nodeGen := nodeMetaGeneration(p)
	cctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	f, err := svc.Files.Get(id).Fields("parents, trashed, mimeType").Context(cctx).Do()
	if err != nil {
		p.HandleAuthError(stamp, err)
		return nodeMeta{}, err
	}
	m := nodeMeta{parents: f.Parents, trashed: f.Trashed, mime: f.MimeType}
	p.metaSetGen(id, f.Parents, metaGen)
	nodeMetaSetGen(p, id, m, nodeGen)
	return m, nil
}

// cachedParents fetches & caches the parents of a file via one account.
func (p *Pool) cachedParents(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) ([]string, error) {
	m, err := p.cachedNode(ctx, svc, id, stamp)
	if err != nil {
		return nil, err
	}
	return m.parents, nil
}

// NodeInfo is the exported snapshot of one Drive node used by handlers for
// trashed / destination-folder checks.
type NodeInfo struct {
	Parents  []string
	Trashed  bool
	MimeType string
	IsFolder bool
}

// NodeInfo fetches (cached) parents/trashed/mimeType for id via svc.
func (p *Pool) NodeInfo(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) (NodeInfo, error) {
	return p.nodeInfoMode(ctx, svc, id, stamp, false)
}

// NodeInfoFresh is NodeInfo bypassing the node metadata cache.
func (p *Pool) NodeInfoFresh(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) (NodeInfo, error) {
	return p.nodeInfoMode(ctx, svc, id, stamp, true)
}

func (p *Pool) nodeInfoMode(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp, fresh bool) (NodeInfo, error) {
	m, err := p.cachedNodeMode(ctx, svc, id, stamp, fresh)
	if err != nil {
		return NodeInfo{}, err
	}
	return NodeInfo{
		Parents:  m.parents,
		Trashed:  m.trashed,
		MimeType: m.mime,
		IsFolder: m.mime == FolderMimeType,
	}, nil
}

// ArchiveVerdict is the outcome of an archive-subtree check. Trashed is set
// when the node itself or any ancestor up to the root is in the trash, so
// handlers can answer 410 instead of a misleading "outside the archive".
type ArchiveVerdict struct {
	Allowed bool
	Trashed bool
}

// IsWithinArchiveRoot reports whether id is inside the archive subtree and
// neither it nor any ancestor is trashed, following ALL parents
// (multi-parent files) with a TTL cache. A verdict is only cached when it
// is certain: Google errors and trashed verdicts yield false for this call
// but are never cached as ancestry, so a transient failure, a dead account
// or a later restore cannot poison the verdict for the whole TTL.
func (p *Pool) IsWithinArchiveRoot(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) bool {
	return p.CheckWithinArchiveRoot(ctx, svc, id, stamp).Allowed
}

// CheckWithinArchiveRoot is IsWithinArchiveRoot with the trashed reason.
func (p *Pool) CheckWithinArchiveRoot(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) ArchiveVerdict {
	return p.checkWithin(ctx, svc, id, stamp, false, false)
}

// CheckWithinArchiveRootFresh is CheckWithinArchiveRoot with every
// node on the ancestry walk re-read from Drive instead of the
// metadata cache.
func (p *Pool) CheckWithinArchiveRootFresh(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) ArchiveVerdict {
	return p.checkWithin(ctx, svc, id, stamp, false, true)
}

// IsWithinArchiveRootAllowTrashed is the restore path: membership in the
// subtree is required, but a trashed node/ancestor does not block it.
func (p *Pool) IsWithinArchiveRootAllowTrashed(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) bool {
	return p.checkWithin(ctx, svc, id, stamp, true, false).Allowed
}

// ancestryWalkTimeout bounds one whole ancestry walk: per-node lookups
// already time out individually, but a 25-deep chain of slow nodes must
// not stack those timeouts into minutes.
var ancestryWalkTimeout = 30 * time.Second

// ancestryMaxNodes caps how many nodes one ancestry/descendant walk
// may expand. Depth alone does not bound a multi-parent DAG: an
// uncertain verdict is deliberately not memoized (see
// withinRootInner), so a wide diamond graph re-walks shared subtrees
// and expansion is exponential in depth without a node budget. The
// cap is far above any real folder chain (depth is already capped
// at ancestryMaxDepth); hitting it yields an uncertain/false-closed
// verdict, never a cached one. A var so tests can shrink it.
var ancestryMaxNodes = 1000

// ancestryBudget is the shared node-expansion counter for one walk.
type ancestryBudget struct{ remaining int }

func (b *ancestryBudget) take() bool {
	if b.remaining <= 0 {
		return false
	}
	b.remaining--
	return true
}

func (p *Pool) checkWithin(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp, allowTrashed, fresh bool) ArchiveVerdict {
	root := p.cfg.RootFolderID()
	if root == "" || !isValidDriveIDLocal(id) {
		return ArchiveVerdict{}
	}
	ctx, cancel := context.WithTimeout(ctx, ancestryWalkTimeout)
	defer cancel()
	gen := p.ancestryGeneration()
	budget := &ancestryBudget{remaining: ancestryMaxNodes}
	return p.withinRoot(ctx, svc, id, stamp, root, 0, map[string]bool{}, map[string]withinResult{}, allowTrashed, gen, fresh, budget)
}

type withinResult struct {
	allowed bool
	certain bool // definitive enough to cache as an ancestry verdict
	trashed bool
}

func (p *Pool) withinRoot(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp, root string, depth int, visiting map[string]bool, memo map[string]withinResult, allowTrashed bool, gen uint64, fresh bool, budget *ancestryBudget) ArchiveVerdict {
	res := p.withinRootInner(ctx, svc, id, stamp, root, depth, visiting, memo, allowTrashed, gen, fresh, budget)
	return ArchiveVerdict{Allowed: res.allowed, Trashed: res.trashed}
}

// withinRootInner walks parents up to the root. Trashed nodes short-circuit
// with certain=false so the negative verdict is never ancestry-cached (a
// restore must take effect immediately, not after ancestryTTL).
// Memo soundness: only certain results (and a node's own trashed state)
// are memoized. An uncertain result depends on the depth budget and the
// visiting set of the path that produced it; memoizing it would poison a
// later, shallower path to the same node with a false negative (or a
// spurious trashed verdict). Uncertain nodes are simply re-walked.
func (p *Pool) withinRootInner(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp, root string, depth int, visiting map[string]bool, memo map[string]withinResult, allowTrashed bool, gen uint64, fresh bool, budget *ancestryBudget) withinResult {
	// Respect the walk deadline and the node budget at every node:
	// cached nodes return without touching Drive, so without this
	// check a walk over cache hits could run far past its context
	// deadline, and a wide multi-parent DAG could expand without
	// bound. Both yield an uncertain verdict (never cached).
	if ctx.Err() != nil || !budget.take() {
		return withinResult{}
	}
	if depth >= ancestryMaxDepth || visiting[id] {
		return withinResult{}
	}
	if res, ok := memo[id]; ok {
		return res
	}
	// The walk always runs (nodeMeta caches each node for nodeMetaTTL), so a
	// trashed ancestor is caught even when an old ancestry verdict exists.
	// The ancestry cache is still maintained for MarkInArchive/compat.
	node, err := p.cachedNodeMode(ctx, svc, id, stamp, fresh)
	if err != nil {
		if id == root {
			// Preserve the old root shortcut when this account cannot read
			// the root node itself: reaching the root ID is membership, and
			// its trashed state simply cannot be proven from here.
			return withinResult{allowed: true}
		}
		return withinResult{}
	}
	if node.trashed && !allowTrashed {
		res := withinResult{trashed: true}
		memo[id] = res
		return res
	}
	if id == root {
		res := withinResult{allowed: true, certain: true}
		memo[id] = res
		return res
	}
	visiting[id] = true
	defer delete(visiting, id)
	if len(node.parents) == 0 {
		p.ancestrySetGen(id, false, gen)
		res := withinResult{certain: true}
		memo[id] = res
		return res
	}
	certain := true
	trashed := false
	for _, parent := range node.parents {
		res := p.withinRootInner(ctx, svc, parent, stamp, root, depth+1, visiting, memo, allowTrashed, gen, fresh, budget)
		if res.allowed {
			// Certainty propagates: an allowed verdict reached through
			// the unreadable-root shortcut is not certain enough to
			// cache as ancestry.
			if res.certain && !allowTrashed {
				p.ancestrySetGen(id, true, gen)
			}
			out := withinResult{allowed: true, certain: res.certain}
			if out.certain {
				memo[id] = out
			}
			return out
		}
		if res.trashed {
			trashed = true
		}
		if !res.certain {
			certain = false
		}
	}
	if certain && !allowTrashed {
		p.ancestrySetGen(id, false, gen)
	}
	out := withinResult{certain: certain, trashed: trashed}
	if certain {
		memo[id] = out
	}
	return out
}

// IsDescendantOrSelf reports whether id is ancestorID itself or sits below
// it (walking id's parents). Used to reject moving a folder into its own
// descendant. An error means the walk could not be completed; callers must
// fail closed.
// errAncestryTooDeep means the descendant walk hit the depth cap with
// parents still unexplored: the answer is unknown, so callers fail closed
// instead of treating "too deep to prove" as "not a descendant".
var errAncestryTooDeep = errors.New("ancestry walk exceeded maximum depth")

// errAncestryTooLarge means the walk hit the node-expansion cap
// (ancestryMaxNodes) with nodes still unexplored: like the depth
// cap, the answer is unknown and callers fail closed.
var errAncestryTooLarge = errors.New("ancestry walk exceeded maximum node count")

func (p *Pool) IsDescendantOrSelf(ctx context.Context, svc *gdrive.Service, ancestorID, id string, stamp HealthStamp) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, ancestryWalkTimeout)
	defer cancel()
	visited := map[string]bool{}
	type frame struct {
		id    string
		depth int
	}
	stack := []frame{{id, 0}}
	budget := &ancestryBudget{remaining: ancestryMaxNodes}
	for len(stack) > 0 {
		// Deadline + node budget at every expansion: cached nodes
		// never touch Drive, so the context would otherwise go
		// unobserved for a whole cache-hit walk.
		if err := ctx.Err(); err != nil {
			return false, err
		}
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur.id == ancestorID {
			return true, nil
		}
		if visited[cur.id] {
			continue
		}
		if !budget.take() {
			return false, errAncestryTooLarge
		}
		visited[cur.id] = true
		node, err := p.cachedNode(ctx, svc, cur.id, stamp)
		if err != nil {
			return false, err
		}
		if cur.depth >= ancestryMaxDepth && len(node.parents) > 0 {
			// Unexplored parents beyond the cap could still lead to
			// ancestorID: fail closed rather than answer false.
			return false, errAncestryTooDeep
		}
		if len(node.parents) > ancestryMaxNodes {
			// One node claiming more parents than the whole walk
			// budget: pushing them all would grow the stack
			// without bound before the budget could fire.
			return false, errAncestryTooLarge
		}
		for _, parent := range node.parents {
			stack = append(stack, frame{parent, cur.depth + 1})
		}
	}
	return false, nil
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
