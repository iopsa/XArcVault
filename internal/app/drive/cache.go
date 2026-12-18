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

// ancestryGet returns the cached verdict for (email, id) only
// if it was computed against root: a verdict from a previous
// archive root must never answer under a new one.
func (p *Pool) ancestryGet(email, id, root string) (bool, bool) {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	key := accountNodeKey{email, id}
	hit, ok := p.ancestry[key]
	if !ok {
		return false, false
	}
	if time.Now().After(hit.expires) || hit.root != root {
		delete(p.ancestry, key)
		return false, false
	}
	return hit.allowed, true
}

func (p *Pool) ancestrySet(email, id string, allowed bool) {
	root := ""
	if p.cfg != nil {
		root = p.cfg.RootFolderID()
	}
	p.ancestryMu.Lock()
	gen := p.ancestryGen
	p.ancestryMu.Unlock()
	p.ancestrySetGen(email, id, allowed, gen, root)
}

// ancestryGeneration snapshots the ancestry cache generation.
func (p *Pool) ancestryGeneration() uint64 {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	return p.ancestryGen
}

// beginAncestryFetch registers a walk touching (email, id) and
// returns its per-key sequence number. Overlapping walks of the
// same key are sequenced by start: only the latest-started walk
// may store its verdict, so a slow older walk finishing last
// cannot overwrite the fresher verdict or reset its TTL. (The
// cache-wide generation alone cannot order two walks that both
// started after the last clear/delete.)
func (p *Pool) beginAncestryFetch(email, id string) uint64 {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	return p.nextAncestrySeqLocked(accountNodeKey{email, id})
}

// nextAncestrySeqLocked issues the next sequence for key and
// records it as the latest. Caller holds ancestryMu.
func (p *Pool) nextAncestrySeqLocked(key accountNodeKey) uint64 {
	if p.ancestrySeq == nil {
		p.ancestrySeq = map[accountNodeKey]uint64{}
	}
	if len(p.ancestrySeq) > ancestryMaxSize {
		// Bound growth from random IDs. Dropping the map only
		// invalidates in-flight stores (their sequence no
		// longer matches), never resurrects a stale one:
		// sequence numbers come from the monotonic counter.
		p.ancestrySeq = map[accountNodeKey]uint64{}
	}
	p.ancestrySeqCounter++
	p.ancestrySeq[key] = p.ancestrySeqCounter
	return p.ancestrySeqCounter
}

// ancestryRootCurrent reports whether root is still the
// configured archive root at store time. A walk that computed
// its verdict against a root that has since changed must not
// store it (the read side also checks the entry's root, and
// ClearCaches bumps the generation, but the store-side recheck
// closes the window where the config changed and the clear has
// not landed yet).
func (p *Pool) ancestryRootCurrent(root string) bool {
	return p.cfg == nil || root == "" || p.cfg.RootFolderID() == root
}

// ancestrySetGen stores a verdict only if no clear/delete raced
// the walk that computed it (generation unchanged since the walk
// started) and the root is still current. A direct store
// supersedes any in-flight walk of the same key.
func (p *Pool) ancestrySetGen(email, id string, allowed bool, gen uint64, root string) {
	if !p.ancestryRootCurrent(root) {
		return
	}
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	if gen != p.ancestryGen {
		return
	}
	key := accountNodeKey{email, id}
	p.nextAncestrySeqLocked(key)
	p.storeAncestryLocked(key, allowed, root)
}

// ancestrySetSeq is ancestrySetGen plus the per-key sequence
// check: a walk superseded by a newer walk of the same key must
// not store.
func (p *Pool) ancestrySetSeq(email, id string, allowed bool, gen, seq uint64, root string) {
	if !p.ancestryRootCurrent(root) {
		return
	}
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	key := accountNodeKey{email, id}
	if gen != p.ancestryGen || seq != p.ancestrySeq[key] {
		return
	}
	p.storeAncestryLocked(key, allowed, root)
}

// storeAncestryLocked writes the entry. Caller holds ancestryMu
// and has already validated gen/seq/root.
func (p *Pool) storeAncestryLocked(key accountNodeKey, allowed bool, root string) {
	if p.ancestry == nil {
		p.ancestry = make(map[accountNodeKey]ancestryEntry)
	}
	// Random outside IDs must not balloon the cache (compatibility).
	if len(p.ancestry) > ancestryMaxSize {
		p.ancestry = make(map[accountNodeKey]ancestryEntry)
	}
	p.ancestry[key] = ancestryEntry{allowed: allowed, root: root, expires: time.Now().Add(ancestryTTL)}
}

// AncestryDelete removes every account's cached verdict for id
// (used after delete) and bumps the generation so an in-flight
// walk cannot resurrect it.
func (p *Pool) AncestryDelete(id string) {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	for key := range p.ancestry {
		if key.id == id {
			delete(p.ancestry, key)
		}
	}
	for key := range p.ancestrySeq {
		if key.id == id {
			delete(p.ancestrySeq, key)
		}
	}
	p.ancestryGen++
}

// MarkInArchive pre-seeds an uploaded file as inside the archive
// (mirrors ancestryCacheSet(driveRes.data.id, true) on upload
// success). The uploading account is not part of this API, so
// the mark is stored under the empty account; positive verdicts
// are never short-circuited by checkWithin (only certain
// negatives are, keyed by the checking account), so this is a
// compat record, not an authorization shortcut.
func (p *Pool) MarkInArchive(id string) {
	p.ancestrySet("", id, true)
}

// --- parents metadata cache ( Improvement over the original Node version: one files.get for
// both ancestry walk and metadata reuse) ---

func (p *Pool) metaGet(email, id string) ([]string, bool) {
	p.metaMu.Lock()
	defer p.metaMu.Unlock()
	key := accountNodeKey{email, id}
	hit, ok := p.meta[key]
	if !ok {
		return nil, false
	}
	if time.Now().After(hit.expires) {
		delete(p.meta, key)
		return nil, false
	}
	// Copy: callers must not mutate the cached slice (or hold
	// it across a later store) — parents are shared state.
	return append([]string(nil), hit.parents...), true
}

func (p *Pool) metaGeneration() uint64 {
	p.metaMu.Lock()
	defer p.metaMu.Unlock()
	return p.metaGen
}

// beginMetaFetch registers a parents fetch for (email, id) and
// returns its per-key sequence number (see beginAncestryFetch):
// only the latest-started fetch of a key may store, so a slow
// older fetch cannot overwrite fresher parents or reset their
// TTL.
func (p *Pool) beginMetaFetch(email, id string) uint64 {
	p.metaMu.Lock()
	defer p.metaMu.Unlock()
	return p.nextMetaSeqLocked(accountNodeKey{email, id})
}

// nextMetaSeqLocked issues the next sequence for key. Caller
// holds metaMu.
func (p *Pool) nextMetaSeqLocked(key accountNodeKey) uint64 {
	if p.metaSeq == nil {
		p.metaSeq = map[accountNodeKey]uint64{}
	}
	if len(p.metaSeq) > metaMaxSize {
		p.metaSeq = map[accountNodeKey]uint64{}
	}
	p.metaSeqCounter++
	p.metaSeq[key] = p.metaSeqCounter
	return p.metaSeqCounter
}

// metaSetGen stores parents only if the meta generation is
// unchanged since the fetch started (no clear/delete raced it).
// A direct store supersedes any in-flight fetch of the same key.
func (p *Pool) metaSetGen(email, id string, parents []string, gen uint64) {
	p.metaMu.Lock()
	defer p.metaMu.Unlock()
	if gen != p.metaGen {
		return
	}
	key := accountNodeKey{email, id}
	p.nextMetaSeqLocked(key)
	p.storeMetaLocked(key, parents)
}

// metaSetSeq is metaSetGen plus the per-key sequence check.
func (p *Pool) metaSetSeq(email, id string, parents []string, gen, seq uint64) {
	p.metaMu.Lock()
	defer p.metaMu.Unlock()
	key := accountNodeKey{email, id}
	if gen != p.metaGen || seq != p.metaSeq[key] {
		return
	}
	p.storeMetaLocked(key, parents)
}

// storeMetaLocked writes the entry (copying parents: the
// caller's slice is Drive-response state it may reuse/mutate).
// Caller holds metaMu and has already validated gen/seq.
func (p *Pool) storeMetaLocked(key accountNodeKey, parents []string) {
	if p.meta == nil {
		p.meta = make(map[accountNodeKey]metaEntry)
	}
	if len(p.meta) > metaMaxSize {
		p.meta = make(map[accountNodeKey]metaEntry)
	}
	p.meta[key] = metaEntry{parents: append([]string(nil), parents...), expires: time.Now().Add(metaTTL)}
}

// MetaDelete drops every account's cached parents of a deleted
// file and bumps the generation so an in-flight fetch cannot
// resurrect them.
func (p *Pool) MetaDelete(id string) {
	p.metaMu.Lock()
	for key := range p.meta {
		if key.id == id {
			delete(p.meta, key)
		}
	}
	for key := range p.metaSeq {
		if key.id == id {
			delete(p.metaSeq, key)
		}
	}
	p.metaGen++
	p.metaMu.Unlock()
	nodeMetaDelete(p, id)
}

// ClearCaches drops every pool cache (ancestry verdicts, parents metadata,
// quotas) plus the package-wide lookup cache, and detaches any
// in-flight StorageStatus round. Called after the archive root
// folder changes so stale verdicts never leak across roots, and by
// Load after every pool-account change (connect/reconnect/remove)
// so no cache or status round probed against the old account set
// survives it.
func (p *Pool) ClearCaches() {
	p.ancestryMu.Lock()
	p.ancestry = make(map[accountNodeKey]ancestryEntry)
	p.ancestrySeq = map[accountNodeKey]uint64{}
	p.ancestryGen++
	p.ancestryMu.Unlock()

	p.metaMu.Lock()
	p.meta = make(map[accountNodeKey]metaEntry)
	p.metaSeq = map[accountNodeKey]uint64{}
	p.metaGen++
	p.metaMu.Unlock()

	p.quotaMu.Lock()
	p.quota = make(map[string]quotaEntry)
	p.quotaGen++
	p.quotaCalls = map[quotaCallKey]*quotaCall{}
	p.quotaMu.Unlock()

	nodeMetaClearPool(p)
	ClearFindCache()
	p.invalidateStorageStatus()
}

// ClearFindCache resets the package-wide file lookup cache and bumps its
// generation, so a pool scan that started before the clear cannot store a
// verdict computed against the old pool/root afterwards.
func ClearFindCache() {
	findCacheMu.Lock()
	findCache = map[string]findCacheEntry{}
	findCacheSeq = map[string]uint64{}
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
	pool  *Pool
	email string
	id    string
}

var (
	nodeMetaMu    sync.Mutex
	nodeMetaCache = map[nodeMetaKey]nodeMeta{}
	// nodeMetaGen is the per-pool generation for the side cache, bumped
	// by every delete/clear so in-flight fetches cannot store stale nodes.
	nodeMetaGen = map[*Pool]uint64{}
	// nodeMetaSeq is the per-key fetch sequence (see
	// beginAncestryFetch): only the latest-started fetch of a node
	// may store it, so a slow older fetch cannot overwrite a
	// fresher node or reset its TTL. Sequence numbers come from
	// one monotonic counter.
	nodeMetaSeq        = map[nodeMetaKey]uint64{}
	nodeMetaSeqCounter uint64
)

func nodeMetaGeneration(p *Pool) uint64 {
	nodeMetaMu.Lock()
	defer nodeMetaMu.Unlock()
	return nodeMetaGen[p]
}

func nodeMetaGet(p *Pool, email, id string) (nodeMeta, bool) {
	nodeMetaMu.Lock()
	defer nodeMetaMu.Unlock()
	key := nodeMetaKey{p, email, id}
	hit, ok := nodeMetaCache[key]
	if !ok || time.Now().After(hit.expires) {
		delete(nodeMetaCache, key)
		return nodeMeta{}, false
	}
	hit.parents = append([]string(nil), hit.parents...)
	return hit, true
}

// beginNodeMetaFetch registers a node fetch and returns its
// per-key sequence number (see beginAncestryFetch).
func beginNodeMetaFetch(p *Pool, email, id string) uint64 {
	nodeMetaMu.Lock()
	defer nodeMetaMu.Unlock()
	return nextNodeMetaSeqLocked(p, email, id)
}

// nextNodeMetaSeqLocked issues the next sequence for the key.
// Caller holds nodeMetaMu.
func nextNodeMetaSeqLocked(p *Pool, email, id string) uint64 {
	if len(nodeMetaSeq) > metaMaxSize {
		nodeMetaSeq = map[nodeMetaKey]uint64{}
	}
	nodeMetaSeqCounter++
	nodeMetaSeq[nodeMetaKey{p, email, id}] = nodeMetaSeqCounter
	return nodeMetaSeqCounter
}

// nodeMetaSetGen stores a node only if the pool's nodeMeta generation is
// unchanged since the fetch started. A direct store supersedes any
// in-flight fetch of the same node.
func nodeMetaSetGen(p *Pool, email, id string, m nodeMeta, gen uint64) {
	nodeMetaMu.Lock()
	defer nodeMetaMu.Unlock()
	if gen != nodeMetaGen[p] {
		return
	}
	nextNodeMetaSeqLocked(p, email, id)
	storeNodeMetaLocked(p, email, id, m)
}

// nodeMetaSetSeq is nodeMetaSetGen plus the per-key sequence check.
func nodeMetaSetSeq(p *Pool, email, id string, m nodeMeta, gen, seq uint64) {
	nodeMetaMu.Lock()
	defer nodeMetaMu.Unlock()
	if gen != nodeMetaGen[p] || seq != nodeMetaSeq[nodeMetaKey{p, email, id}] {
		return
	}
	storeNodeMetaLocked(p, email, id, m)
}

// storeNodeMetaLocked writes the entry. Caller holds nodeMetaMu and
// has already validated gen/seq.
func storeNodeMetaLocked(p *Pool, email, id string, m nodeMeta) {
	if len(nodeMetaCache) > metaMaxSize {
		nodeMetaCache = map[nodeMetaKey]nodeMeta{}
	}
	m.parents = append([]string(nil), m.parents...)
	m.expires = time.Now().Add(nodeMetaTTL)
	nodeMetaCache[nodeMetaKey{p, email, id}] = m
}

// nodeMetaDelete drops every account's cached node for id.
func nodeMetaDelete(p *Pool, id string) {
	nodeMetaMu.Lock()
	for key := range nodeMetaCache {
		if key.pool == p && key.id == id {
			delete(nodeMetaCache, key)
		}
	}
	for key := range nodeMetaSeq {
		if key.pool == p && key.id == id {
			delete(nodeMetaSeq, key)
		}
	}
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
	for k := range nodeMetaSeq {
		if k.pool == p {
			delete(nodeMetaSeq, k)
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
		if hit, ok := nodeMetaGet(p, stamp.Email, id); ok {
			return hit, nil
		}
	}
	metaGen := p.metaGeneration()
	nodeGen := nodeMetaGeneration(p)
	// Per-key sequencing: if a newer fetch of this node started
	// while this one was in flight, this (older) result must not
	// overwrite the newer entry or reset its TTL.
	metaSeq := p.beginMetaFetch(stamp.Email, id)
	nodeSeq := beginNodeMetaFetch(p, stamp.Email, id)
	cctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	f, err := svc.Files.Get(id).Fields("parents, trashed, mimeType").Context(cctx).Do()
	if err != nil {
		p.HandleAuthError(stamp, err)
		return nodeMeta{}, err
	}
	m := nodeMeta{parents: append([]string(nil), f.Parents...), trashed: f.Trashed, mime: f.MimeType}
	p.metaSetSeq(stamp.Email, id, f.Parents, metaGen, metaSeq)
	nodeMetaSetSeq(p, stamp.Email, id, m, nodeGen, nodeSeq)
	return m, nil
}

// cachedParents fetches & caches the parents of a file via one account.
// Parents-only callers read the meta cache (metaTTL) directly: it
// outlives the nodeMeta side cache (nodeMetaTTL, which also carries
// the fast-moving trashed flag), so a parents-only walk stays off
// Drive for the full designed TTL instead of refetching at 30s.
func (p *Pool) cachedParents(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) ([]string, error) {
	return p.cachedParentsMode(ctx, svc, id, stamp, false)
}

func (p *Pool) cachedParentsMode(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp, fresh bool) ([]string, error) {
	if !fresh {
		if parents, ok := p.metaGet(stamp.Email, id); ok {
			return parents, nil
		}
	}
	m, err := p.cachedNodeMode(ctx, svc, id, stamp, fresh)
	if err != nil {
		return nil, err
	}
	return append([]string(nil), m.parents...), nil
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
		Parents:  append([]string(nil), m.parents...),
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
	// Uncertain: the walk could not prove membership either way
	// (Drive error, deadline, depth/node budget) — distinct from
	// a certain "outside the archive". Handlers answer 503, not
	// a misleading 403, for an uncertain verdict.
	Uncertain bool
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
// metadata cache. Use it for the final authorization check before
// a mutation (delete/move/rename/…), where acting on a verdict
// cached before a wait — the file may have been moved out of the
// archive or trashed meanwhile — would be a TOCTOU hole. The fresh
// nodes still refresh the metadata cache for later checks.
func (p *Pool) CheckWithinArchiveRootFresh(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) ArchiveVerdict {
	return p.checkWithin(ctx, svc, id, stamp, false, true)
}

// IsWithinArchiveRootFresh is the bool form of
// CheckWithinArchiveRootFresh (fresh ancestry verification
// bypassing the node-metadata cache), for handlers that do not
// need the trashed reason.
func (p *Pool) IsWithinArchiveRootFresh(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) bool {
	return p.CheckWithinArchiveRootFresh(ctx, svc, id, stamp).Allowed
}

// IsWithinArchiveRootAllowTrashed is the restore path: membership in the
// subtree is required, but a trashed node/ancestor does not block it.
func (p *Pool) IsWithinArchiveRootAllowTrashed(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) bool {
	return p.CheckWithinArchiveRootAllowTrashed(ctx, svc, id, stamp).Allowed
}

// CheckWithinArchiveRootAllowTrashed is the verdict form of
// IsWithinArchiveRootAllowTrashed (restore): Uncertain separates
// "Drive could not prove membership" (503) from a certain
// outside-the-archive (403).
func (p *Pool) CheckWithinArchiveRootAllowTrashed(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) ArchiveVerdict {
	return p.checkWithin(ctx, svc, id, stamp, true, false)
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
	// Certain-negative verdicts are read back from the ancestry
	// cache (ancestryTTL): repeated probes of an outside file
	// must not re-walk Drive every time. Positive verdicts are
	// deliberately NOT short-circuited — the walk (nodeMeta-
	// cached, nodeMetaTTL) is what catches a trashed/moved-out
	// ancestor within seconds instead of ancestryTTL. Fresh and
	// allow-trashed checks always walk. The entry is keyed by
	// the checking account and the root it was computed
	// against, and generation/root are rechecked after the
	// read: a root change or clear landing during the read
	// must not let a stale negative answer under the new state.
	gen := p.ancestryGeneration()
	if !fresh && !allowTrashed && id != root {
		if allowed, ok := p.ancestryGet(stamp.Email, id, root); ok && !allowed {
			if p.ancestryGeneration() != gen || p.cfg.RootFolderID() != root {
				return ArchiveVerdict{Uncertain: true}
			}
			return ArchiveVerdict{}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, ancestryWalkTimeout)
	defer cancel()
	budget := &ancestryBudget{remaining: ancestryMaxNodes}
	verdict := p.withinRoot(ctx, svc, id, stamp, root, 0, map[string]bool{}, map[string]withinResult{}, allowTrashed, gen, fresh, budget)
	// The generation/root the walk ran against may have moved
	// under it (root change, ClearCaches, delete): the cache
	// stores are generation-guarded, but the RETURNED verdict
	// was not — an Allowed computed against the old root must
	// not authorize a download/delete/rename under the new one.
	if p.ancestryGeneration() != gen || p.cfg.RootFolderID() != root {
		return ArchiveVerdict{Uncertain: true}
	}
	return verdict
}

type withinResult struct {
	allowed bool
	certain bool // definitive enough to cache as an ancestry verdict
	trashed bool
	// trashedCertain: trash is PROVEN (the node itself, or every
	// parent chain resolved certain with a trashed one among
	// them). A trashed parent beside an uncertain parent proves
	// nothing — membership may hold via the uncertain chain —
	// so that verdict is Uncertain (503), not Trashed (410).
	trashedCertain bool
}

func (p *Pool) withinRoot(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp, root string, depth int, visiting map[string]bool, memo map[string]withinResult, allowTrashed bool, gen uint64, fresh bool, budget *ancestryBudget) ArchiveVerdict {
	res := p.withinRootInner(ctx, svc, id, stamp, root, depth, visiting, memo, allowTrashed, gen, fresh, budget)
	return ArchiveVerdict{
		Allowed:   res.allowed,
		Trashed:   res.trashed && (res.certain || res.trashedCertain),
		Uncertain: !res.allowed && !res.certain && !res.trashedCertain,
	}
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
	if visiting[id] {
		return withinResult{}
	}
	// The root check comes BEFORE the depth cap: a chain that
	// reaches the root exactly at (or beyond) the cap has
	// proven membership, and answering uncertain there made
	// deep-but-valid folders unusable. Non-root nodes at the
	// cap still stop (their parents are unexplored).
	if depth >= ancestryMaxDepth && id != root {
		return withinResult{}
	}
	if res, ok := memo[id]; ok {
		return res
	}
	// Per-key sequencing for the ancestry verdict store below: a
	// newer walk touching this (account, id) supersedes this
	// walk's store.
	seq := p.beginAncestryFetch(stamp.Email, id)
	// The walk always runs (nodeMeta caches each node for nodeMetaTTL), so a
	// trashed ancestor is caught even when an old ancestry verdict exists.
	// The ancestry cache is still maintained for MarkInArchive/compat.
	node, err := p.cachedNodeMode(ctx, svc, id, stamp, fresh)
	if err != nil {
		// Unreadable node — including the root itself — is
		// uncertain, never allowed: the old root shortcut
		// authorized files under a root whose trashed state
		// (or existence) this account could not prove. A
		// parent pointer to the root ID proves the chain, not
		// that the root is alive; fail closed (503) and let
		// another parent chain or a later retry prove it.
		return withinResult{}
	}
	if node.trashed && !allowTrashed {
		res := withinResult{trashed: true, trashedCertain: true}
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
	node.parents = dedupeStrings(node.parents)
	if len(node.parents) == 0 {
		p.ancestrySetSeq(stamp.Email, id, false, gen, seq, root)
		res := withinResult{certain: true}
		memo[id] = res
		return res
	}
	certain := true
	trashed := false
	// proofCertain: every parent chain resolved definitively
	// (certain, or proven-trashed). Trash is only proven when
	// no chain is left uncertain.
	proofCertain := true
	for _, parent := range node.parents {
		res := p.withinRootInner(ctx, svc, parent, stamp, root, depth+1, visiting, memo, allowTrashed, gen, fresh, budget)
		if res.allowed {
			// Certainty propagates: an allowed verdict reached through
			// the unreadable-root shortcut is not certain enough to
			// cache as ancestry.
			if res.certain && !allowTrashed {
				p.ancestrySetSeq(stamp.Email, id, true, gen, seq, root)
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
			if !res.trashedCertain {
				proofCertain = false
			}
		}
	}
	if certain && !allowTrashed {
		p.ancestrySetSeq(stamp.Email, id, false, gen, seq, root)
	}
	out := withinResult{certain: certain, trashed: trashed, trashedCertain: trashed && proofCertain}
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
	return p.isDescendantOrSelf(ctx, svc, ancestorID, id, stamp, false)
}

// IsDescendantOrSelfFresh is IsDescendantOrSelf with uncached node
// reads, for the move path: a cached parent chain must not let a
// folder be moved into a descendant it gained after the cache
// entry was written.
func (p *Pool) IsDescendantOrSelfFresh(ctx context.Context, svc *gdrive.Service, ancestorID, id string, stamp HealthStamp) (bool, error) {
	return p.isDescendantOrSelf(ctx, svc, ancestorID, id, stamp, true)
}

func (p *Pool) isDescendantOrSelf(ctx context.Context, svc *gdrive.Service, ancestorID, id string, stamp HealthStamp, fresh bool) (bool, error) {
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
		parents, err := p.cachedParentsMode(ctx, svc, cur.id, stamp, fresh)
		if err != nil {
			return false, err
		}
		parents = dedupeStrings(parents)
		if cur.depth >= ancestryMaxDepth && len(parents) > 0 {
			// Unexplored parents beyond the cap could still lead to
			// ancestorID: fail closed rather than answer false.
			return false, errAncestryTooDeep
		}
		if len(parents) > ancestryMaxNodes {
			// One node claiming more parents than the whole walk
			// budget: pushing them all would grow the stack
			// without bound before the budget could fire.
			return false, errAncestryTooLarge
		}
		for _, parent := range parents {
			stack = append(stack, frame{parent, cur.depth + 1})
		}
	}
	return false, nil
}

// dedupeStrings removes duplicate parents preserving order: a
// crafted/duplicated parents list must not multiply walk work
// (uncertain results are deliberately not memoized, so each
// duplicate would re-walk its subtree against the node budget).
func dedupeStrings(in []string) []string {
	if len(in) < 2 {
		return in
	}
	seen := make(map[string]bool, len(in))
	out := in[:0]
	// in is a caller-owned copy (meta/node caches copy on
	// read), so filtering in place is safe.
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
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
