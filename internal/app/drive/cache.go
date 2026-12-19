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

// trimMapSample bounds a map by evicting an arbitrary quarter
// (Go map iteration order) once it exceeds max, instead of the
// old wholesale reset that dropped every entry — including hot
// ones — the moment a cap was crossed. Caller holds the map's
// mutex. For sequence maps eviction only invalidates in-flight
// stores; for entry maps it only costs a refetch.
func trimMapSample[K comparable, V any](m map[K]V, max int) {
	if len(m) <= max {
		return
	}
	trimMapSampleTo(m, max*3/4)
}

// trimMapSampleTo evicts arbitrary entries until len(m) <= target.
func trimMapSampleTo[K comparable, V any](m map[K]V, target int) {
	for k := range m {
		if len(m) <= target {
			break
		}
		delete(m, k)
	}
}

// trimCacheMap is trimMapSample for TTL entry maps: expired
// entries go first, then an arbitrary sample down to 3/4 of
// max — ALWAYS down to 3/4 once the cap was crossed, even
// when the expired scan alone brought the map back under
// max. Dropping only to max left no headroom in steady-state
// churn (one entry expiring per store): every following store
// crossed the cap again and re-scanned all max entries under
// the cache lock, O(max) per store. Evicting to 3/4 makes
// the scan amortized O(1) per store (one scan per max/4
// stores); the extra evicted entries only cost a refetch.
//
// expired receives the trim's single now: capturing it once
// here keeps a time.Now() clock read per entry out of the
// O(max) scan under the caller's cache lock (and judges every
// entry against the same instant).
func trimCacheMap[K comparable, V any](m map[K]V, max int, expired func(V, time.Time) bool) {
	if len(m) <= max {
		return
	}
	now := time.Now()
	for k, v := range m {
		if expired(v, now) {
			delete(m, k)
		}
	}
	trimMapSampleTo(m, max*3/4)
}

// deleteTombstones scopes a cache delete to ONE file id: each
// delete takes the next counter value and records it for that
// id. A fetch/walk snapshots the counter when it starts; its
// store/verdict is dropped only if an id it actually touched
// was deleted after the snapshot — not pool-wide, which used to
// kill every in-flight ancestry walk (Uncertain) and drop every
// in-flight store on any single file delete. Guarded by the
// owning cache's mutex.
type deleteTombstones[K comparable] struct {
	counter uint64
	byID    map[K]tombstoneMark
	// queue holds marks in mark order (oldest first) for
	// amortized pruning: each queue entry is popped once, so
	// mark() never scans the whole map under the cache lock
	// (the old prune was O(map) on every delete past the cap).
	// Entries superseded by a re-mark of the same id, or whose
	// map entry a clear removed, are stale and skipped by
	// sequence check when popped. head is the pop cursor;
	// the consumed prefix is compacted away periodically.
	queue []tombstoneQueueEntry[K]
	head  int
	// lastPrune throttles opportunistic pruning from read
	// paths (maybePruneLocked): marks prune on every delete,
	// but if deletes stop, aged marks and the queue/map
	// capacity they grew would otherwise linger forever —
	// nothing else ever pruned them.
	lastPrune time.Time
}

type tombstoneMark struct {
	seq uint64
	at  time.Time
}

type tombstoneQueueEntry[K comparable] struct {
	id  K
	seq uint64
	at  time.Time
}

// tombstoneMinLifetime is how long a delete tombstone must live
// before pruning may drop it, however many deletes followed.
// It must cover BOTH windows a tombstone guards:
//   - in-flight walks/scans/fetches (at most ancestryWalkTimeout
//     30s / scanTimeout 30s / lookupTimeout 15s detached), whose
//     stores/verdicts land within that window; and
//   - already-cached entries the tombstone lazily invalidates
//     on read, which live up to their cache TTL. The longest
//     is ancestryTTL (10m; meta 2m, nodeMeta/find 30s), and an
//     ancestry entry's proof chain may name the deleted folder,
//     so dropping the folder's tombstone at the old 2m let a
//     derived negative answer stale for the remaining ~8m.
//
// Hence ancestryTTL plus a margin. The map may exceed
// ancestryMaxSize while marks are young; growth is bounded by
// the delete rate over one lifetime window (each mark is one
// authenticated delete), and aged marks prune oldest-first.
const tombstoneMinLifetime = ancestryTTL + time.Minute

// mark records a delete of id.
func (t *deleteTombstones[K]) mark(id K) {
	if t.byID == nil {
		t.byID = map[K]tombstoneMark{}
	}
	t.counter++
	now := time.Now()
	t.byID[id] = tombstoneMark{seq: t.counter, at: now}
	t.queue = append(t.queue, tombstoneQueueEntry[K]{id: id, seq: t.counter, at: now})
	t.pruneLocked(now)
}

// pruneLocked drops aged marks oldest-first from the queue
// front. A young live mark at the front stops the prune (every
// later mark is younger), so a young mark is never dropped
// however many deletes followed. Stale queue entries (re-marked
// id, cleared map entry) are popped whenever they reach the
// front. Each entry pops once: amortized O(1) per mark.
// Caller holds the owning cache's mutex.
// tombstonePruneInterval throttles read-path pruning: aged
// marks only become prunable tombstoneMinLifetime after they
// were made, so checking once a minute loses nothing and
// keeps the read path at one time comparison.
const tombstonePruneInterval = time.Minute

// maybePruneLocked is pruneLocked throttled for read paths:
// the caller already holds the owning cache's mutex and has
// a clock reading, so the common case costs one comparison.
func (t *deleteTombstones[K]) maybePruneLocked(now time.Time) {
	if len(t.queue) == 0 || now.Sub(t.lastPrune) < tombstonePruneInterval {
		return
	}
	t.pruneLocked(now)
}

func (t *deleteTombstones[K]) pruneLocked(now time.Time) {
	t.lastPrune = now
	cutoff := now.Add(-tombstoneMinLifetime)
	deleted := 0
	for t.head < len(t.queue) {
		front := t.queue[t.head]
		live := t.byID[front.id].seq == front.seq
		if live && !front.at.Before(cutoff) {
			break // oldest live mark is young; all later are younger
		}
		if live {
			delete(t.byID, front.id)
			deleted++
		}
		t.head++
	}
	// Compact the consumed prefix so the queue slice itself
	// stays proportional to live marks, and SHRINK the
	// backing array when it is mostly dead capacity: plain
	// compaction kept the burst-peak capacity allocated for
	// the life of the process.
	live := len(t.queue) - t.head
	switch {
	case live == 0:
		t.queue = nil
		t.head = 0
		if len(t.byID) == 0 {
			t.byID = nil // release the map's buckets too
		}
	case cap(t.queue) > 4096 && live*4 < cap(t.queue):
		kept := make([]tombstoneQueueEntry[K], live, live*2)
		copy(kept, t.queue[t.head:])
		t.queue = kept
		t.head = 0
	case t.head > 1024 && t.head*2 >= len(t.queue):
		t.queue = append(t.queue[:0], t.queue[t.head:]...)
		t.head = 0
	}
	// Go maps never shrink on delete: after a mass expiry
	// the bucket array stays at burst-peak size. Rebuild
	// when this prune deleted at least 4x what remains
	// (the copy is then amortized against the deletes).
	if deleted >= 1024 && len(t.byID)*4 <= deleted {
		kept := make(map[K]tombstoneMark, len(t.byID))
		for id, mark := range t.byID {
			kept[id] = mark
		}
		t.byID = kept
	}
}

// reset drops every mark (cache clear): the clear generation
// bump already invalidates outstanding snapshots/entries.
func (t *deleteTombstones[K]) reset() {
	t.byID = nil
	t.queue = nil
	t.head = 0
	t.lastPrune = time.Time{}
}

// deletedAfter reports whether id was deleted after the
// snapshot counter value was taken.
func (t *deleteTombstones[K]) deletedAfter(id K, snapshot uint64) bool {
	return t.byID[id].seq > snapshot
}

// anyDeletedAfter reports whether any id in proof was deleted
// after the snapshot. An overflowed proof (see proofSet)
// conservatively matches ANY delete after the snapshot.
// (String-keyed only: proof sets hold file ids.)
func anyProofDeletedAfter(t *deleteTombstones[string], proof proofSet, snapshot uint64) bool {
	// Fast path: no delete at all since the snapshot (the
	// common case) is O(1), not O(proof) under the cache lock.
	if t.counter == snapshot {
		return false
	}
	if proof.overflow {
		return true
	}
	// Iterative traversal; the stack slice is only allocated
	// when a multi-parent union node is actually met — a
	// plain ancestor chain walks the next pointers directly.
	var stack []*proofNode
	for node := proof.head; node != nil; {
		if t.byID[node.id].seq > snapshot {
			return true
		}
		if len(node.sets) > 0 {
			for _, set := range node.sets {
				if set.head != nil {
					stack = append(stack, set.head)
				}
			}
		}
		node = node.next
		if node == nil && len(stack) > 0 {
			node = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
		}
	}
	return false
}

// proofSet is the set of nodes a verdict depends on, capped:
// unioning proof maps at every node of a wide multi-parent DAG
// was O(nodes^2) map copying, and even a plain 25-deep chain
// copied a growing map at every level (~86 allocations /
// 16KB per cached walk). A proof is instead a persistent
// chain: proofWith allocates ONE node pointing at the child
// proof(s), which are shared immutably with memoized results
// and cache entries. Past proofMaxNodes counted nodes the
// set overflows to a conservative "depends on everything"
// marker: any later delete invalidates it (a refetch/
// Uncertain, never a stale answer), and unioning an
// overflowed set is O(1). Duplicate nodes (a shared subtree
// reached via two parents) are counted and traversed as-is:
// the count cap bounds traversal, and duplicates only make
// overflow trigger earlier (conservative), never a stale
// answer.
type proofSet struct {
	head     *proofNode
	size     int // counted nodes, duplicates included
	overflow bool
}

type proofNode struct {
	id string
	// next is the single child chain (the common parent-chain
	// case: traversal is a plain loop, no stack allocation).
	next *proofNode
	// sets holds the child proofs of a multi-parent union;
	// copied at union time so the caller's slice may be reused.
	sets []proofSet
}

// proofMaxNodes caps a stored proof set. Real chains are at
// most ancestryMaxDepth (25) long; only wide certain-negative
// DAGs approach the cap.
const proofMaxNodes = 128

// proofWith returns {id} unioned with the given proof sets.
func proofWith(id string, sets ...proofSet) proofSet {
	total := 1
	for _, set := range sets {
		if set.overflow {
			return proofSet{overflow: true}
		}
		total += set.size
	}
	if total > proofMaxNodes {
		// The union might still fit after dedupe, but counting
		// exactly is the O(n^2) work the cap exists to avoid;
		// overflow conservatively.
		return proofSet{overflow: true}
	}
	node := &proofNode{id: id}
	switch len(sets) {
	case 0:
	case 1:
		node.next = sets[0].head
	default:
		node.sets = append([]proofSet(nil), sets...)
	}
	return proofSet{head: node, size: total}
}

// --- ancestry cache (implements lines 469-487) ---

// ancestryGet returns the cached verdict for (email, id) only
// if it was computed against root: a verdict from a previous
// archive root must never answer under a new one.
func (p *Pool) ancestryGet(email, id, root string) (bool, bool) {
	allowed, _, ok := p.ancestryGetProof(email, id, root)
	return allowed, ok
}

// ancestryGetProof is ancestryGet plus the entry's proof set,
// for the caller's post-read staleness recheck. The entry is
// dropped when ANY node in its proof chain was tombstoned
// after it was stored — not just the file itself: a folder
// moved into the archive tombstones only the folder, and a
// derived negative for a file under it must not answer stale
// for the rest of ancestryTTL.
func (p *Pool) ancestryGetProof(email, id, root string) (bool, proofSet, bool) {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	now := time.Now()
	p.ancestryDeletes.maybePruneLocked(now)
	key := accountNodeKey{email, id}
	hit, ok := p.ancestry[key]
	if !ok {
		return false, proofSet{}, false
	}
	if now.After(hit.expires) || hit.root != root ||
		p.ancestryDeletes.deletedAfter(id, hit.deleteSeq) ||
		anyProofDeletedAfter(&p.ancestryDeletes, hit.proof, hit.deleteSeq) {
		delete(p.ancestry, key)
		return false, proofSet{}, false
	}
	return hit.allowed, hit.proof, true
}

func (p *Pool) ancestrySet(email, id string, allowed bool) {
	root := ""
	if p.cfg != nil {
		root = p.cfg.RootFolderID()
	}
	p.ancestrySetGen(email, id, allowed, p.ancestryGeneration(), root)
}

// ancestryGenSnapshot identifies the ancestry cache state a
// walk/store started against: the pool-wide clear generation
// (ClearCaches/root change) plus the per-file delete counter
// (AncestryDelete tombstones). A delete scopes to its file; a
// clear scopes to everything.
type ancestryGenSnapshot struct {
	clear   uint64
	deletes uint64
}

// ancestryGeneration snapshots the ancestry cache generation.
func (p *Pool) ancestryGeneration() ancestryGenSnapshot {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	return ancestryGenSnapshot{clear: p.ancestryGen, deletes: p.ancestryDeletes.counter}
}

// ancestryGenCurrentLocked reports whether snap's clear
// generation is still current. Caller holds ancestryMu.
func (p *Pool) ancestryClearCurrentLocked(snap ancestryGenSnapshot) bool {
	return snap.clear == p.ancestryGen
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
	// Bound growth from random IDs by evicting a sample, not a
	// wholesale reset. Eviction only invalidates in-flight
	// stores (their sequence no longer matches), never
	// resurrects a stale one: sequence numbers come from the
	// monotonic counter.
	trimMapSample(p.ancestrySeq, ancestryMaxSize)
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

// ancestrySetGen stores a verdict only if no clear raced the
// walk that computed it, the file itself was not deleted since
// the snapshot, and the root is still current. A direct store
// supersedes any in-flight walk of the same key.
func (p *Pool) ancestrySetGen(email, id string, allowed bool, gen ancestryGenSnapshot, root string) {
	if !p.ancestryRootCurrent(root) {
		return
	}
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	if !p.ancestryClearCurrentLocked(gen) || p.ancestryDeletes.deletedAfter(id, gen.deletes) {
		return
	}
	key := accountNodeKey{email, id}
	p.nextAncestrySeqLocked(key)
	p.trimAncestryLocked(key)
	p.storeAncestryLocked(key, allowed, root, proofWith(id))
}

// ancestrySetSeq is ancestrySetGen plus the per-key sequence
// check: a walk superseded by a newer walk of the same key must
// not store.
func (p *Pool) ancestrySetSeq(email, id string, allowed bool, gen ancestryGenSnapshot, seq uint64, root string) {
	p.ancestrySetSeqVisited(p.CaptureHealthStamp(email), id, allowed, gen, seq, root, proofWith(id))
}

// ancestrySetSeqVisited additionally drops the store when any
// node in the verdict's proof chain (the ancestors the verdict
// actually depends on — not every node the walk visited, so a
// failed sibling branch cannot invalidate a verdict proven via
// another parent) was deleted after the walk started.
func (p *Pool) ancestrySetSeqVisited(stamp HealthStamp, id string, allowed bool, gen ancestryGenSnapshot, seq uint64, root string, proof proofSet) {
	if !p.ancestryRootCurrent(root) {
		return
	}
	// Trim BEFORE taking healthMu (withCurrentStamp): the
	// O(cache) eviction scan must not run inside the stamp
	// critical section. Trimming for a store that then drops
	// is harmless (eviction only costs a refetch); the map may
	// exceed the cap by the number of concurrent stores, and
	// the next store trims again.
	p.ancestryMu.Lock()
	p.trimAncestryLocked(accountNodeKey{stamp.Email, id})
	p.ancestryMu.Unlock()
	// Grant-stamp validation at store time (see withCurrentStamp).
	p.withCurrentStamp(stamp, func() {
		p.ancestryMu.Lock()
		defer p.ancestryMu.Unlock()
		key := accountNodeKey{stamp.Email, id}
		if !p.ancestryClearCurrentLocked(gen) || seq != p.ancestrySeq[key] ||
			p.ancestryDeletes.deletedAfter(id, gen.deletes) ||
			anyProofDeletedAfter(&p.ancestryDeletes, proof, gen.deletes) {
			return
		}
		p.storeAncestryLocked(key, allowed, root, proof)
	})
}

// trimAncestryLocked bounds the verdict cache when a new key
// is about to land: expired entries first, then a sample —
// never a wholesale reset that also drops every hot verdict.
// Caller holds ancestryMu.
func (p *Pool) trimAncestryLocked(key accountNodeKey) {
	if _, exists := p.ancestry[key]; !exists {
		trimCacheMap(p.ancestry, ancestryMaxSize, func(e ancestryEntry, now time.Time) bool {
			return now.After(e.expires)
		})
	}
}

// storeAncestryLocked writes the entry, proof chain included
// (see ancestryGetProof). Caller holds ancestryMu, has already
// validated gen/seq/root, and trimmed via trimAncestryLocked.
// Negative verdicts expire after ancestryNegativeTTL, not the
// positive ancestryTTL (see pool.go).
func (p *Pool) storeAncestryLocked(key accountNodeKey, allowed bool, root string, proof proofSet) {
	if p.ancestry == nil {
		p.ancestry = make(map[accountNodeKey]ancestryEntry)
	}
	ttl := ancestryTTL
	if !allowed {
		ttl = ancestryNegativeTTL
	}
	p.ancestry[key] = ancestryEntry{allowed: allowed, root: root, expires: time.Now().Add(ttl),
		deleteSeq: p.ancestryDeletes.counter, proof: proof}
}

// AncestryDelete removes every account's cached verdict for id
// (used after delete) and tombstones id so an in-flight walk
// that touched it cannot resurrect or rely on its verdict.
// Scoped to this file: it deliberately does NOT bump the
// pool-wide clear generation, which used to turn every
// concurrent walk of unrelated files Uncertain and drop every
// in-flight store on any single delete. In-flight singleflight
// walks for id are detached so new callers start a fresh walk
// (existing waiters get Uncertain via the tombstone check).
func (p *Pool) AncestryDelete(id string) {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	// Lazy invalidation: entries carry the delete counter at
	// store time and ancestryGet drops any entry a later
	// tombstone covers, so deleting one file no longer scans
	// the whole verdict/sequence maps under the lock (O(cache)
	// per delete, blocking unrelated lookups). Sequence
	// entries are left for the next walk of the key to
	// overwrite (bounded by trimMapSample); in-flight stores
	// are dropped by the tombstone check. Detaching in-flight
	// walks scans only the concurrency-bounded call map.
	for key := range p.ancestryCalls {
		if key.id == id {
			delete(p.ancestryCalls, key)
		}
	}
	p.ancestryDeletes.mark(id)
}

// MarkInArchive is a no-op kept for call-site compatibility
// (round 33 low): positive ancestry verdicts are never read back
// (checkWithin only short-circuits certain negatives), so storing
// one was write-only cache churn that could evict a useful
// negative verdict for the same key. Uploads/creates therefore
// seed nothing; the next check walks (nodeMeta-cached) as before.
func (p *Pool) MarkInArchive(id string) {}

// --- parents metadata cache ( Improvement over the original Node version: one files.get for
// both ancestry walk and metadata reuse) ---

func (p *Pool) metaGet(email, id string) ([]string, bool) {
	p.metaMu.Lock()
	defer p.metaMu.Unlock()
	now := time.Now()
	p.metaDeletes.maybePruneLocked(now)
	key := accountNodeKey{email, id}
	hit, ok := p.meta[key]
	if !ok {
		return nil, false
	}
	if now.After(hit.expires) || p.metaDeletes.deletedAfter(id, hit.deleteSeq) {
		delete(p.meta, key)
		return nil, false
	}
	// Copy: callers must not mutate the cached slice (or hold
	// it across a later store) — parents are shared state.
	return append([]string(nil), hit.parents...), true
}

// metaGenSnapshot is ancestryGenSnapshot for the parents cache.
type metaGenSnapshot struct {
	clear   uint64
	deletes uint64
}

func (p *Pool) metaGeneration() metaGenSnapshot {
	p.metaMu.Lock()
	defer p.metaMu.Unlock()
	return metaGenSnapshot{clear: p.metaGen, deletes: p.metaDeletes.counter}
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
	trimMapSample(p.metaSeq, metaMaxSize)
	p.metaSeqCounter++
	p.metaSeq[key] = p.metaSeqCounter
	return p.metaSeqCounter
}

// metaSetGen stores parents only if no clear raced the fetch
// and the file itself was not deleted since the snapshot
// (per-file tombstone, not a pool-wide generation bump). A
// direct store supersedes any in-flight fetch of the same key.
func (p *Pool) metaSetGen(email, id string, parents []string, gen metaGenSnapshot) {
	p.metaMu.Lock()
	defer p.metaMu.Unlock()
	if gen.clear != p.metaGen || p.metaDeletes.deletedAfter(id, gen.deletes) {
		return
	}
	key := accountNodeKey{email, id}
	p.nextMetaSeqLocked(key)
	p.trimMetaLocked(key)
	p.storeMetaLocked(key, parents)
}

// metaSetSeq is metaSetGen plus the per-key sequence check.
func (p *Pool) metaSetSeq(email, id string, parents []string, gen metaGenSnapshot, seq uint64) {
	p.metaSetSeqStamp(p.CaptureHealthStamp(email), id, parents, gen, seq)
}

// metaSetSeqStamp is metaSetSeq with grant-stamp validation at
// store time (see withCurrentStamp).
func (p *Pool) metaSetSeqStamp(stamp HealthStamp, id string, parents []string, gen metaGenSnapshot, seq uint64) {
	// Trim outside healthMu (see ancestrySetSeqVisited).
	p.metaMu.Lock()
	p.trimMetaLocked(accountNodeKey{stamp.Email, id})
	p.metaMu.Unlock()
	p.withCurrentStamp(stamp, func() {
		p.metaMu.Lock()
		defer p.metaMu.Unlock()
		key := accountNodeKey{stamp.Email, id}
		if gen.clear != p.metaGen || seq != p.metaSeq[key] || p.metaDeletes.deletedAfter(id, gen.deletes) {
			return
		}
		p.storeMetaLocked(key, parents)
	})
}

// trimMetaLocked bounds the parents cache for a new key.
// Caller holds metaMu.
func (p *Pool) trimMetaLocked(key accountNodeKey) {
	if _, exists := p.meta[key]; !exists {
		trimCacheMap(p.meta, metaMaxSize, func(e metaEntry, now time.Time) bool {
			return now.After(e.expires)
		})
	}
}

// storeMetaLocked writes the entry (copying parents: the
// caller's slice is Drive-response state it may reuse/mutate).
// Caller holds metaMu, has validated gen/seq, and trimmed.
func (p *Pool) storeMetaLocked(key accountNodeKey, parents []string) {
	if p.meta == nil {
		p.meta = make(map[accountNodeKey]metaEntry)
	}
	p.meta[key] = metaEntry{parents: append([]string(nil), parents...), expires: time.Now().Add(metaTTL),
		deleteSeq: p.metaDeletes.counter}
}

// MetaDelete drops every account's cached parents of a deleted
// file and tombstones it (per-file) so an in-flight fetch of
// that file cannot resurrect them, without dropping every
// other file's in-flight store.
func (p *Pool) MetaDelete(id string) {
	// Lazy invalidation via tombstone + per-entry deleteSeq
	// (see AncestryDelete): no full-map scan under metaMu.
	p.metaMu.Lock()
	p.metaDeletes.mark(id)
	p.metaMu.Unlock()
	nodeMetaDelete(p, id)
	p.detachNodeCalls(id)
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
	// Detach in-flight walks: new callers must not join a walk
	// started against the old snapshot/root (existing waiters
	// get Uncertain from the generation check). Tombstones are
	// pruned; the clear-generation bump already invalidates
	// every outstanding snapshot.
	p.ancestryCalls = map[ancestryCallKey]*ancestryCall{}
	p.ancestryDeletes.reset()
	p.ancestryGen++
	p.ancestryMu.Unlock()

	p.metaMu.Lock()
	p.meta = make(map[accountNodeKey]metaEntry)
	p.metaSeq = map[accountNodeKey]uint64{}
	p.metaDeletes.reset()
	p.metaGen++
	p.metaMu.Unlock()

	p.quotaMu.Lock()
	p.quota = make(map[string]quotaEntry)
	p.quotaGen++
	for _, call := range p.quotaCalls {
		call.superseded = true // waiters re-probe (see quotaFor)
		if call.cancel != nil {
			call.cancel()
		}
	}
	p.quotaCalls = map[quotaCallKey]*quotaCall{}
	p.quotaBackoff = map[string]quotaBackoffEntry{}
	// Prune per-account quota bookkeeping (see
	// InvalidateQuotaAll for why this cannot resurrect stores).
	// quotaBackoffClearGen values come from a monotonic
	// counter, so resetting the map cannot reissue a value a
	// pre-clear probe snapshotted (its backoff write also
	// fails the quotaGen/cacheEpoch guards).
	p.quotaBackoffClearGen = map[string]uint64{}
	p.quotaAcctGen = map[string]uint64{}
	p.quotaProbeSeq = map[string]uint64{}
	p.quotaInvalidateAt = map[string]quotaInvalidateMark{}
	// Pending deductions survive (completed-upload bytes), but
	// expired ones are pruned here too, not only on adjust:
	// expired-prefix prune per account (running totals stay
	// exact), not a scan of every live entry under quotaMu.
	now := time.Now()
	for acct := range p.pendingDeductions {
		p.prunePendingAccountLocked(acct, now)
	}
	p.quotaMu.Unlock()

	p.detachAllNodeCalls()
	nodeMetaClearPool(p)
	ClearFindCache()
	p.invalidateStorageStatus()
	// Epoch bump LAST: a cache hit read before this clear but
	// returned after it observes the epoch change and re-reads
	// (quotaFor/cachedNodeMode), while a reader starting after
	// the bump sees the cleared maps (mutex happens-before).
	p.cacheEpoch.Add(1)
}

// ClearFindCache resets the package-wide file lookup cache and bumps its
// generation, so a pool scan that started before the clear cannot store a
// verdict computed against the old pool/root afterwards.
func ClearFindCache() {
	findCacheMu.Lock()
	findCache = map[string]findCacheEntry{}
	findCacheSeq = map[string]uint64{}
	// Detach in-flight scans: new callers must not join a scan
	// started against the old pool/root.
	findCalls = map[findCallKey]*findCall{}
	findDeletes.reset()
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
	// deleteSeq is the nodeMeta delete counter at store time:
	// a tombstone past it lazily invalidates the entry on read
	// (see AncestryDelete).
	deleteSeq uint64
}

type nodeMetaKey struct {
	pool  *Pool
	email string
	id    string
}

var (
	nodeMetaMu    sync.Mutex
	nodeMetaCache = map[nodeMetaKey]nodeMeta{}
	// The per-pool CLEAR generation for the side cache lives
	// on the Pool (Pool.nodeMetaClearGen, guarded by
	// nodeMetaMu), not in a package-global map[*Pool]uint64:
	// that map grew by one entry per Pool ever created and
	// its pointer keys kept every discarded Pool alive.
	// Deletes scope per file via nodeMetaDeletes tombstones
	// instead of bumping the clear generation pool-wide.
	nodeMetaDeletes deleteTombstones[nodeDeleteKey]
	// nodeMetaSeq is the per-key fetch sequence (see
	// beginAncestryFetch): only the latest-started fetch of a node
	// may store it, so a slow older fetch cannot overwrite a
	// fresher node or reset its TTL. Sequence numbers come from
	// one monotonic counter.
	nodeMetaSeq        = map[nodeMetaKey]uint64{}
	nodeMetaSeqCounter uint64
)

// nodeDeleteKey scopes a nodeMeta delete tombstone to one pool+file.
type nodeDeleteKey struct {
	pool *Pool
	id   string
}

// nodeMetaGenSnapshot is ancestryGenSnapshot for the node cache.
type nodeMetaGenSnapshot struct {
	clear   uint64
	deletes uint64
}

func nodeMetaGeneration(p *Pool) nodeMetaGenSnapshot {
	nodeMetaMu.Lock()
	defer nodeMetaMu.Unlock()
	return nodeMetaGenSnapshot{clear: p.nodeMetaClearGen, deletes: nodeMetaDeletes.counter}
}

func nodeMetaGet(p *Pool, email, id string) (nodeMeta, bool) {
	nodeMetaMu.Lock()
	defer nodeMetaMu.Unlock()
	now := time.Now()
	nodeMetaDeletes.maybePruneLocked(now)
	key := nodeMetaKey{p, email, id}
	hit, ok := nodeMetaCache[key]
	if !ok || now.After(hit.expires) ||
		nodeMetaDeletes.deletedAfter(nodeDeleteKey{p, id}, hit.deleteSeq) {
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
	trimMapSample(nodeMetaSeq, metaMaxSize)
	nodeMetaSeqCounter++
	nodeMetaSeq[nodeMetaKey{p, email, id}] = nodeMetaSeqCounter
	return nodeMetaSeqCounter
}

// nodeMetaSetGen stores a node only if no clear raced the fetch
// and the file itself was not deleted since the snapshot. A
// direct store supersedes any in-flight fetch of the same node.
func nodeMetaSetGen(p *Pool, email, id string, m nodeMeta, gen nodeMetaGenSnapshot) {
	nodeMetaMu.Lock()
	defer nodeMetaMu.Unlock()
	if gen.clear != p.nodeMetaClearGen || nodeMetaDeletes.deletedAfter(nodeDeleteKey{p, id}, gen.deletes) {
		return
	}
	nextNodeMetaSeqLocked(p, email, id)
	trimNodeMetaLocked(p, email, id)
	storeNodeMetaLocked(p, email, id, m)
}

// nodeMetaSetSeq is nodeMetaSetGen plus the per-key sequence check.
func nodeMetaSetSeq(p *Pool, email, id string, m nodeMeta, gen nodeMetaGenSnapshot, seq uint64) {
	nodeMetaSetSeqStamp(p, p.CaptureHealthStamp(email), id, m, gen, seq)
}

// nodeMetaSetSeqStamp is nodeMetaSetSeq with grant-stamp
// validation at store time (see withCurrentStamp).
func nodeMetaSetSeqStamp(p *Pool, stamp HealthStamp, id string, m nodeMeta, gen nodeMetaGenSnapshot, seq uint64) {
	// Trim outside healthMu (see ancestrySetSeqVisited).
	nodeMetaMu.Lock()
	trimNodeMetaLocked(p, stamp.Email, id)
	nodeMetaMu.Unlock()
	p.withCurrentStamp(stamp, func() {
		nodeMetaMu.Lock()
		defer nodeMetaMu.Unlock()
		if gen.clear != p.nodeMetaClearGen || seq != nodeMetaSeq[nodeMetaKey{p, stamp.Email, id}] ||
			nodeMetaDeletes.deletedAfter(nodeDeleteKey{p, id}, gen.deletes) {
			return
		}
		storeNodeMetaLocked(p, stamp.Email, id, m)
	})
}

// trimNodeMetaLocked bounds the node cache for a new key.
// Caller holds nodeMetaMu.
func trimNodeMetaLocked(p *Pool, email, id string) {
	if _, exists := nodeMetaCache[nodeMetaKey{p, email, id}]; !exists {
		trimCacheMap(nodeMetaCache, metaMaxSize, func(m nodeMeta, now time.Time) bool {
			return now.After(m.expires)
		})
	}
}

// storeNodeMetaLocked writes the entry. Caller holds nodeMetaMu,
// has validated gen/seq, and trimmed.
func storeNodeMetaLocked(p *Pool, email, id string, m nodeMeta) {
	m.parents = append([]string(nil), m.parents...)
	m.expires = time.Now().Add(nodeMetaTTL)
	m.deleteSeq = nodeMetaDeletes.counter
	nodeMetaCache[nodeMetaKey{p, email, id}] = m
}

// nodeMetaDelete drops every account's cached node for id.
func nodeMetaDelete(p *Pool, id string) {
	// Lazy invalidation via tombstone + per-entry deleteSeq
	// (see AncestryDelete): no full-map scan under nodeMetaMu.
	nodeMetaMu.Lock()
	nodeMetaDeletes.mark(nodeDeleteKey{p, id})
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
	for k := range nodeMetaDeletes.byID {
		if k.pool == p {
			delete(nodeMetaDeletes.byID, k)
		}
	}
	// The queue entries for the marks just deleted are stale
	// now; prune opportunistically so they (and the capacity
	// behind them) do not linger behind a young live mark
	// from another pool any longer than the throttle allows.
	nodeMetaDeletes.maybePruneLocked(time.Now())
	p.nodeMetaClearGen++
	nodeMetaMu.Unlock()
}

// clearAccountCaches drops every non-quota cache entry computed
// under email's grant (ancestry verdicts, parents, node meta,
// find results found via — or definitively missed by — that
// account) and detaches its in-flight walks/fetches/scans.
// Called by ClearHealth after the health generation bump:
// stores are stamp-validated, so an old-grant store landing
// after the bump is dropped, and entries stored before it are
// removed here — a reconnected grant never reads verdicts its
// predecessor's visibility produced. No clear-generation bump:
// a new-grant walk already in flight must keep its verdict
// (its stores are stamp-current); deleting its just-stored
// entries here only costs a refetch.
// clearAccountBatch bounds one lock hold of clearAccountCaches'
// map scans (round 33 low): the caches hold up to ancestryMaxSize/
// metaMaxSize entries, and scanning+deleting them all under the
// cache mutex stalled every concurrent lookup for the duration.
// Deleting in batches and dropping the lock between them bounds
// each hold; entries stored meanwhile under the NEW grant may
// also be swept (only costs a refetch — stores are stamp-gated,
// so nothing old-grant can land after the generation bump that
// precedes this clear; see ClearHealth).
const clearAccountBatch = 512

// deleteKeysBatched deletes every key matching match from m,
// holding mu for at most clearAccountBatch deletions at a time.
// The scan restarts after each batch; with no matches (the common
// reconnect of a quiet account) it is one scan under one hold,
// exactly as before.
func deleteKeysBatched[K comparable, V any](mu *sync.Mutex, m map[K]V, match func(K) bool) {
	for {
		mu.Lock()
		deleted := 0
		for key := range m {
			if match(key) {
				delete(m, key)
				deleted++
				if deleted >= clearAccountBatch {
					break
				}
			}
		}
		mu.Unlock()
		if deleted < clearAccountBatch {
			return
		}
	}
}

func (p *Pool) clearAccountCaches(email string) {
	deleteKeysBatched(&p.ancestryMu, p.ancestry, func(key accountNodeKey) bool {
		return key.email == email
	})
	deleteKeysBatched(&p.ancestryMu, p.ancestrySeq, func(key accountNodeKey) bool {
		return key.email == email
	})
	deleteKeysBatched(&p.ancestryMu, p.ancestryCalls, func(key ancestryCallKey) bool {
		return key.email == email
	})
	deleteKeysBatched(&p.metaMu, p.meta, func(key accountNodeKey) bool {
		return key.email == email
	})
	deleteKeysBatched(&p.metaMu, p.metaSeq, func(key accountNodeKey) bool {
		return key.email == email
	})
	deleteKeysBatched(&nodeMetaMu, nodeMetaCache, func(key nodeMetaKey) bool {
		return key.pool == p && key.email == email
	})
	deleteKeysBatched(&nodeMetaMu, nodeMetaSeq, func(key nodeMetaKey) bool {
		return key.pool == p && key.email == email
	})
	deleteKeysBatched(&p.nodeCallMu, p.nodeCalls, func(key nodeCallKey) bool {
		return key.email == email
	})

	// Find cache is package-wide: drop entries this account
	// found and cached-missing verdicts (a definitive miss
	// under the old grant's visibility may be a hit under the
	// new one), detach in-flight scans of this pool (a joiner
	// after the reconnect must not receive a scan probed with
	// the old grant), and bump the clear generation so an
	// in-flight scan cannot store its old-grant verdict.
	// Existing waiters still get their scan's result, which
	// FindFile stamp-validates before returning.
	findCacheMu.Lock()
	for id, entry := range findCache {
		if (entry.pool == nil || entry.pool == p) &&
			(entry.missing || (entry.found != nil && entry.found.Email == email)) {
			delete(findCache, id)
		}
	}
	for key := range findCalls {
		if key.pool == p {
			delete(findCalls, key)
		}
	}
	findCacheGen++
	findCacheMu.Unlock()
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
// nodeCallKey identifies one in-flight node fetch: account,
// file, fresh mode, grant identity and client, so a fresh
// re-verification never joins a cached-mode fetch and a
// reconnected grant never joins the old grant's fetch.
type nodeCallKey struct {
	email string
	id    string
	fresh bool
	epoch uint64
	gen   uint64
	svc   *gdrive.Service
}

type nodeCall struct {
	done chan struct{}
	m    nodeMeta
	err  error
}

// detachNodeCalls drops in-flight node fetches for id from the
// singleflight map (delete): new callers fetch fresh instead of
// joining a pre-delete fetch. Existing waiters still receive
// that fetch's result; their stores are tombstone-dropped.
func (p *Pool) detachNodeCalls(id string) {
	p.nodeCallMu.Lock()
	for key := range p.nodeCalls {
		if key.id == id {
			delete(p.nodeCalls, key)
		}
	}
	p.nodeCallMu.Unlock()
}

func (p *Pool) detachAllNodeCalls() {
	p.nodeCallMu.Lock()
	p.nodeCalls = map[nodeCallKey]*nodeCall{}
	p.nodeCallMu.Unlock()
}

// Concurrency bounds for detached Drive work. Fresh
// walks/fetches never singleflight-join, and shared
// (non-fresh) walks/fetches/find scans join only per key, so
// a burst of fresh checks — or of distinct shared keys — used
// to spawn unbounded detached goroutines (each walk up to
// ancestryWalkTimeout, each node fetch lookupTimeout, each
// find scan scanTimeout fanning out to every account), all
// hammering Drive and lingering past caller cancellation.
// Pool semaphores bound how many run at once; queueing is
// ctx-aware and happens in the CALLER before any goroutine is
// spawned or singleflight call registered, so a caller
// cancelled while queued leaves nothing behind, and a caller
// cancelled after spawning leaves at most its
// semaphore-bounded, timeout-bounded work. Waiters joining an
// already-registered call take no slot (the leader's slot
// covers the shared work) and stay ctx-aware on call.done.
//
// Fresh and shared work use separate semaphores: a shared
// burst must not starve fresh pre-mutation checks. No
// deadlock cycle exists in either family: a walk holds a walk
// slot while its nodes take node slots one at a time, but a
// node fetch never takes a walk (or find) slot, and find
// scans take no walk/node slot — slot holders always make
// progress bounded by their fetch/scan timeouts, and node
// capacity is 2x walk capacity so walks alone cannot fill it.
// Vars so tests can shrink them (read at lazy init, per pool).
var (
	freshWalkLimit  = parallelScanLimit
	freshNodeLimit  = 2 * parallelScanLimit
	sharedWalkLimit = parallelScanLimit
	sharedNodeLimit = 2 * parallelScanLimit
	// Each find scan fans out to parallelScanLimit account
	// probes internally, so fewer concurrent scans.
	findScanLimit = parallelScanLimit / 2
)

// errStaleHealthStamp: a verdict/node fetched under a grant
// that has since been reconnected/imported must not be
// returned as current (its visibility may differ from the new
// grant's). Callers treat it like any fetch error: uncertain,
// fail closed, retry with a fresh client/stamp.
var errStaleHealthStamp = errors.New("account grant changed during check")

func (p *Pool) freshSemaphores() (walk, node chan struct{}) {
	p.freshSemMu.Lock()
	defer p.freshSemMu.Unlock()
	if p.freshWalkSem == nil {
		p.freshWalkSem = make(chan struct{}, freshWalkLimit)
	}
	if p.freshNodeSem == nil {
		p.freshNodeSem = make(chan struct{}, freshNodeLimit)
	}
	return p.freshWalkSem, p.freshNodeSem
}

// sharedSemaphores is freshSemaphores for the non-fresh
// singleflight families (ancestry walk, node fetch, find scan).
func (p *Pool) sharedSemaphores() (walk, node, find chan struct{}) {
	p.freshSemMu.Lock()
	defer p.freshSemMu.Unlock()
	if p.sharedWalkSem == nil {
		p.sharedWalkSem = make(chan struct{}, sharedWalkLimit)
	}
	if p.sharedNodeSem == nil {
		p.sharedNodeSem = make(chan struct{}, sharedNodeLimit)
	}
	if p.findScanSem == nil {
		p.findScanSem = make(chan struct{}, findScanLimit)
	}
	return p.sharedWalkSem, p.sharedNodeSem, p.findScanSem
}

// acquireSlot takes a semaphore slot or gives up when ctx
// ends. The returned release must be called exactly once.
// Cancellation is re-checked after acquiring: when a slot is
// free AND ctx is already done, select picks randomly, and
// handing the slot out would let the caller spawn detached
// work for a request that is already gone.
func acquireSlot(ctx context.Context, sem chan struct{}) (func(), bool) {
	select {
	case sem <- struct{}{}:
		if ctx.Err() != nil {
			<-sem
			return nil, false
		}
		return func() { <-sem }, true
	case <-ctx.Done():
		return nil, false
	}
}

func (p *Pool) cachedNodeMode(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp, fresh bool) (nodeMeta, error) {
	if err := ctx.Err(); err != nil {
		return nodeMeta{}, err
	}
	if !fresh {
		epoch := p.cacheEpoch.Load()
		if hit, ok := nodeMetaGet(p, stamp.Email, id); ok && p.cacheEpoch.Load() == epoch {
			if !p.stampCurrent(stamp) {
				return nodeMeta{}, errStaleHealthStamp
			}
			return hit, nil
		}
		// Epoch moved (changed-snapshot swap cleared caches
		// while the hit was read): fall through and refetch
		// instead of serving the old-grant node.
	}
	if fresh {
		// Fresh reads never join an in-flight fetch: any fetch
		// already running started before this caller, so its
		// node may predate the move/trash the caller waited
		// through — joining it would silently downgrade the
		// fresh re-verification to a cached-mode verdict
		// (TOCTOU). Run an unregistered fetch of our own; the
		// generation snapshots are taken now, at registration.
		// Concurrency is semaphore-bounded with a ctx-aware
		// queue in the caller (see freshWalkLimit).
		_, nodeSem := p.freshSemaphores()
		release, ok := acquireSlot(ctx, nodeSem)
		if !ok {
			return nodeMeta{}, ctx.Err()
		}
		call := &nodeCall{done: make(chan struct{})}
		metaGen, nodeGen := p.metaGeneration(), nodeMetaGeneration(p)
		// Round 38 low: cap the detached fresh fetch by
		// the caller's remaining deadline, like the fresh
		// walk (round 37). An in-gate re-verdict runs on a
		// 10s ctx; the fetch previously held its freshNodeSem
		// slot for the full lookupTimeout after the caller
		// returned Uncertain and released the gate, so
		// later in-gate checks queued behind dead work.
		fetchTimeout := lookupTimeout
		if deadline, ok := ctx.Deadline(); ok {
			if remaining := time.Until(deadline); remaining < fetchTimeout {
				fetchTimeout = remaining
			}
		}
		go func() {
			defer release()
			p.runNodeFetch(ctx, nodeCallKey{}, call, svc, id, stamp, metaGen, nodeGen, fetchTimeout)
		}()
		select {
		case <-call.done:
			if call.err == nil && !p.stampCurrent(stamp) {
				return nodeMeta{}, errStaleHealthStamp
			}
			m := call.m
			m.parents = append([]string(nil), m.parents...)
			return m, call.err
		case <-ctx.Done():
			return nodeMeta{}, ctx.Err()
		}
	}
	// Singleflight: concurrent walks/checks touching the same
	// node share one Files.Get instead of stampeding Drive per
	// caller. The fetch runs detached with its own lookupTimeout
	// budget; leader/waiters return promptly on their own
	// cancellation without poisoning the shared fetch.
	// Distinct-key fetches are semaphore-bounded (see
	// sharedNodeLimit): a would-be leader queues ctx-aware in
	// the caller BEFORE registering, so a cancelled queued
	// leader spawns/registers nothing; a duplicate that queued
	// behind its own key's leader releases its slot and joins
	// instead of fetching twice.
	key := nodeCallKey{email: stamp.Email, id: id, fresh: fresh, epoch: stamp.epoch, gen: stamp.gen, svc: svc}
	p.nodeCallMu.Lock()
	if p.nodeCalls == nil {
		p.nodeCalls = map[nodeCallKey]*nodeCall{}
	}
	call, flying := p.nodeCalls[key]
	p.nodeCallMu.Unlock()
	if !flying {
		_, nodeSem, _ := p.sharedSemaphores()
		release, ok := acquireSlot(ctx, nodeSem)
		if !ok {
			return nodeMeta{}, ctx.Err()
		}
		p.nodeCallMu.Lock()
		if existing, flying := p.nodeCalls[key]; flying {
			p.nodeCallMu.Unlock()
			release()
			call = existing
		} else {
			call = &nodeCall{done: make(chan struct{})}
			p.nodeCalls[key] = call
			// Generation snapshots at registration, not inside
			// the goroutine: a clear/delete landing before the
			// goroutine runs must still drop this fetch's stores.
			metaGen, nodeGen := p.metaGeneration(), nodeMetaGeneration(p)
			p.nodeCallMu.Unlock()
			go func() {
				defer release()
				p.runNodeFetch(ctx, key, call, svc, id, stamp, metaGen, nodeGen, lookupTimeout)
			}()
		}
	}
	select {
	case <-call.done:
		if call.err == nil && !p.stampCurrent(stamp) {
			return nodeMeta{}, errStaleHealthStamp
		}
		m := call.m
		m.parents = append([]string(nil), m.parents...)
		return m, call.err
	case <-ctx.Done():
		return nodeMeta{}, ctx.Err()
	}
}

// runNodeFetch executes the shared node fetch for one
// singleflight call and publishes its result.
func (p *Pool) runNodeFetch(ctx context.Context, key nodeCallKey, call *nodeCall, svc *gdrive.Service, id string, stamp HealthStamp, metaGen metaGenSnapshot, nodeGen nodeMetaGenSnapshot, timeout time.Duration) {
	m, err := p.fetchNode(ctx, svc, id, stamp, metaGen, nodeGen, timeout)
	p.nodeCallMu.Lock()
	if p.nodeCalls[key] == call {
		delete(p.nodeCalls, key)
	}
	call.m, call.err = m, err
	close(call.done)
	p.nodeCallMu.Unlock()
}

// fetchNode performs one Drive node fetch and stores it in the
// meta/nodeMeta caches under generation+sequence guards.
func (p *Pool) fetchNode(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp, metaGen metaGenSnapshot, nodeGen nodeMetaGenSnapshot, timeout time.Duration) (nodeMeta, error) {
	// Per-key sequencing: if a newer fetch of this node started
	// while this one was in flight, this (older) result must not
	// overwrite the newer entry or reset its TTL.
	metaSeq := p.beginMetaFetch(stamp.Email, id)
	nodeSeq := beginNodeMetaFetch(p, stamp.Email, id)
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	f, err := svc.Files.Get(id).Fields("parents, trashed, mimeType").SupportsAllDrives(true).Context(cctx).Do()
	if err != nil {
		p.HandleAuthError(stamp, err)
		return nodeMeta{}, err
	}
	m := nodeMeta{parents: append([]string(nil), f.Parents...), trashed: f.Trashed, mime: f.MimeType}
	p.metaSetSeqStamp(stamp, id, f.Parents, metaGen, metaSeq)
	nodeMetaSetSeqStamp(p, stamp, id, m, nodeGen, nodeSeq)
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
		epoch := p.cacheEpoch.Load()
		if parents, ok := p.metaGet(stamp.Email, id); ok && p.cacheEpoch.Load() == epoch {
			if !p.stampCurrent(stamp) {
				return nil, errStaleHealthStamp
			}
			return parents, nil
		}
	}
	m, err := p.cachedNodeMode(ctx, svc, id, stamp, fresh)
	if err != nil {
		return nil, err
	}
	// cachedNodeMode already returns a caller-owned copy of
	// parents on every path; copying again here was pure waste.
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
		// m.parents is already a caller-owned copy (see
		// cachedParentsMode).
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

// CheckWithinArchiveRootAllowTrashedFresh is
// CheckWithinArchiveRootAllowTrashed with every node on the
// ancestry walk re-read from Drive instead of the metadata
// cache (the fresh walk machinery of
// CheckWithinArchiveRootFresh, allow-trashed mode): the final
// authorization check before a restore mutation, where acting
// on a membership verdict cached before a wait — the file may
// have been moved out of the archive meanwhile — would be a
// TOCTOU hole. A trashed node/ancestor still does not block.
func (p *Pool) CheckWithinArchiveRootAllowTrashedFresh(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp) ArchiveVerdict {
	return p.checkWithin(ctx, svc, id, stamp, true, true)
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
	if ctx.Err() != nil {
		return ArchiveVerdict{Uncertain: true}
	}
	root := p.cfg.RootFolderID()
	if root == "" || !isValidDriveIDLocal(id) {
		return ArchiveVerdict{}
	}
	// Certain-negative verdicts are read back from the ancestry
	// cache (ancestryNegativeTTL): repeated probes of an outside file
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
		if allowed, proof, ok := p.ancestryGetProof(stamp.Email, id, root); ok && !allowed {
			// Scoped recheck: a clear/root change, a delete of
			// any proof-chain node during the read, or a grant
			// change (stamp no longer current) invalidates the
			// negative; an unrelated file's delete does not.
			if p.ancestrySnapshotStale(gen, proof) || p.cfg.RootFolderID() != root ||
				!p.stampCurrent(stamp) {
				return ArchiveVerdict{Uncertain: true}
			}
			return ArchiveVerdict{}
		}
	}
	if fresh {
		// Fresh walks never join an in-flight walk: any walk
		// already running started before this caller, so its
		// nodes may predate the move/trash the caller waited
		// through — joining it would silently downgrade the
		// fresh re-verification (the final authorization check
		// before a mutation) to a pre-wait verdict (TOCTOU).
		// Run an unregistered walk of our own, generation
		// snapshot taken now. Concurrency is semaphore-bounded
		// with a ctx-aware queue in the caller: a caller
		// cancelled while queued spawns nothing (see
		// freshWalkLimit).
		walkSem, _ := p.freshSemaphores()
		release, ok := acquireSlot(ctx, walkSem)
		if !ok {
			return ArchiveVerdict{Uncertain: true}
		}
		call := &ancestryCall{done: make(chan struct{})}
		walkGen := p.ancestryGeneration()
		// Round 37 low: cap the detached walk by the
		// caller's remaining deadline. An in-gate fresh
		// re-verdict runs on a 10s ctx, but the walk
		// goroutine previously kept its semaphore slot
		// for the full 30s ancestryWalkTimeout after
		// the caller had already returned Uncertain --
		// gate released, slot pinned, fresh checks
		// queueing behind dead work.
		walkTimeout := ancestryWalkTimeout
		if deadline, ok := ctx.Deadline(); ok {
			if remaining := time.Until(deadline); remaining < walkTimeout {
				walkTimeout = remaining
			}
		}
		go func() {
			defer release()
			p.runAncestryWalk(ctx, ancestryCallKey{}, call, svc, id, stamp, root, allowTrashed, fresh, walkGen, walkTimeout, ancestryMaxNodes)
		}()
		select {
		case <-call.done:
			return call.verdict
		case <-ctx.Done():
			return ArchiveVerdict{Uncertain: true}
		}
	}
	// Singleflight: concurrent checks of the same file/account/
	// mode share one walk. Allow-trashed mode is a separate key
	// (it must not join a trash-blocking walk). The walk runs
	// detached with its own ancestryWalkTimeout budget;
	// leader/waiters return Uncertain promptly on their own
	// cancellation. Distinct-key walks are semaphore-bounded
	// (see sharedWalkLimit) with the same caller-side ctx-aware
	// admission as node fetches: a cancelled queued leader
	// registers/spawns nothing, and a duplicate that queued
	// behind its own key's leader releases its slot and joins.
	// The walk's node fetches take sharedNodeSem slots (never
	// the reverse), so holding a walk slot while queueing for
	// a node slot cannot deadlock (see sharedWalkLimit).
	key := ancestryCallKey{email: stamp.Email, id: id, root: root,
		allowTrashed: allowTrashed, fresh: fresh, epoch: stamp.epoch, gen: stamp.gen, svc: svc}
	p.ancestryMu.Lock()
	if p.ancestryCalls == nil {
		p.ancestryCalls = map[ancestryCallKey]*ancestryCall{}
	}
	call, flying := p.ancestryCalls[key]
	p.ancestryMu.Unlock()
	if !flying {
		walkSem, _, _ := p.sharedSemaphores()
		release, ok := acquireSlot(ctx, walkSem)
		if !ok {
			return ArchiveVerdict{Uncertain: true}
		}
		p.ancestryMu.Lock()
		if existing, flying := p.ancestryCalls[key]; flying {
			p.ancestryMu.Unlock()
			release()
			call = existing
		} else {
			call = &ancestryCall{done: make(chan struct{})}
			p.ancestryCalls[key] = call
			// Generation snapshot under ancestryMu at
			// registration, not inside the goroutine: a
			// clear/delete landing before the goroutine runs
			// must still invalidate this walk's verdict and
			// stores.
			walkGen := ancestryGenSnapshot{clear: p.ancestryGen, deletes: p.ancestryDeletes.counter}
			p.ancestryMu.Unlock()
			go func() {
				defer release()
				p.runAncestryWalk(ctx, key, call, svc, id, stamp, root, allowTrashed, fresh, walkGen, ancestryWalkTimeout, ancestryMaxNodes)
			}()
		}
	}
	select {
	case <-call.done:
		return call.verdict
	case <-ctx.Done():
		return ArchiveVerdict{Uncertain: true}
	}
}

// ancestryCallKey identifies one in-flight ancestry walk.
type ancestryCallKey struct {
	email        string
	id           string
	root         string
	allowTrashed bool
	fresh        bool
	epoch        uint64
	gen          uint64
	svc          *gdrive.Service
}

type ancestryCall struct {
	done    chan struct{}
	verdict ArchiveVerdict
}

// ancestrySnapshotStale reports whether a clear landed since
// gen, or any file in the proof set was deleted since gen.
func (p *Pool) ancestrySnapshotStale(gen ancestryGenSnapshot, proof proofSet) bool {
	p.ancestryMu.Lock()
	defer p.ancestryMu.Unlock()
	return gen.clear != p.ancestryGen || anyProofDeletedAfter(&p.ancestryDeletes, proof, gen.deletes)
}

// runAncestryWalk executes the shared walk for one singleflight
// call and publishes its verdict.
func (p *Pool) runAncestryWalk(ctx context.Context, key ancestryCallKey, call *ancestryCall, svc *gdrive.Service, id string, stamp HealthStamp, root string, allowTrashed, fresh bool, gen ancestryGenSnapshot, timeout time.Duration, maxNodes int) {
	verdict := p.ancestryWalk(ctx, svc, id, stamp, root, allowTrashed, fresh, gen, timeout, maxNodes)
	p.ancestryMu.Lock()
	if p.ancestryCalls[key] == call {
		delete(p.ancestryCalls, key)
	}
	call.verdict = verdict
	close(call.done)
	p.ancestryMu.Unlock()
}

// ancestryWalk is one detached ancestry walk with its
// generation/root/delete rechecks.
func (p *Pool) ancestryWalk(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp, root string, allowTrashed, fresh bool, gen ancestryGenSnapshot, timeout time.Duration, maxNodes int) ArchiveVerdict {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	budget := &ancestryBudget{remaining: maxNodes}
	res := p.withinRootInner(ctx, svc, id, stamp, root, 0, map[string]bool{}, map[string]withinResult{}, allowTrashed, gen, fresh, budget)
	verdict := ArchiveVerdict{
		Allowed:   res.allowed,
		Trashed:   res.trashed && (res.certain || res.trashedCertain),
		Uncertain: !res.allowed && !res.certain && !res.trashedCertain,
	}
	// The state the walk ran against may have moved under it
	// (root change, ClearCaches, or a delete of a node in the
	// verdict's proof chain): the cache stores are guarded, but
	// the RETURNED verdict was not — an Allowed computed against
	// the old root, or through a since-deleted ancestor, must
	// not authorize a download/delete/rename under the new
	// state. Scoped to the proof chain, not every visited node:
	// deleting a failed sibling branch the verdict does not
	// depend on no longer turns it Uncertain.
	// A grant change during the walk (reconnect/import) also
	// voids the returned verdict: it was computed under the
	// old grant's visibility, which the new grant may not
	// share. Uncertain fails closed; the caller retries with
	// a fresh client/stamp.
	if p.ancestrySnapshotStale(gen, res.proof) || p.cfg.RootFolderID() != root ||
		!p.stampCurrent(stamp) {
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
	// proof is the set of nodes this verdict depends on: for an
	// allowed verdict the one chain to the root, for a certain
	// negative / proven-trashed verdict every explored chain,
	// for a trashed/root/parentless node just itself. Delete
	// invalidation scopes to it (see ancestryWalk).
	proof proofSet
}

// withinRootInner walks parents up to the root. Trashed nodes short-circuit
// with certain=false so the negative verdict is never ancestry-cached (a
// restore must take effect immediately, not after ancestryTTL).
// Memo soundness: only certain results (and a node's own trashed state)
// are memoized. An uncertain result depends on the depth budget and the
// visiting set of the path that produced it; memoizing it would poison a
// later, shallower path to the same node with a false negative (or a
// spurious trashed verdict). Uncertain nodes are simply re-walked.
func (p *Pool) withinRootInner(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp, root string, depth int, visiting map[string]bool, memo map[string]withinResult, allowTrashed bool, gen ancestryGenSnapshot, fresh bool, budget *ancestryBudget) withinResult {
	// Respect the walk deadline at every node: cached nodes
	// return without touching Drive, so without this check a
	// walk over cache hits could run far past its context
	// deadline. An expired deadline yields an uncertain
	// verdict (never cached).
	if ctx.Err() != nil {
		return withinResult{}
	}
	// Memo BEFORE the visiting/depth/budget checks: only
	// certain (depth- and path-independent) results are
	// memoized, so a memo hit is a proven verdict however
	// this path reached the node. Checking depth/budget
	// first turned a proven verdict uncertain when a wide
	// DAG re-reached the node deep or late, and charged the
	// node budget for expansions that never happen.
	if res, ok := memo[id]; ok {
		return res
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
	if !budget.take() {
		return withinResult{}
	}
	// Per-key sequencing for the ancestry verdict store below: a
	// newer walk touching this (account, id) supersedes this
	// walk's store.
	seq := p.beginAncestryFetch(stamp.Email, id)
	// The walk always runs (nodeMeta caches each node for nodeMetaTTL), so a
	// trashed ancestor is caught even when an old ancestry verdict exists.
	// Only certain-negative verdicts are stored (see below).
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
		res := withinResult{trashed: true, trashedCertain: true, proof: proofWith(id)}
		memo[id] = res
		return res
	}
	if id == root {
		res := withinResult{allowed: true, certain: true, proof: proofWith(id)}
		memo[id] = res
		return res
	}
	visiting[id] = true
	defer delete(visiting, id)
	// Bound the parents list BEFORE dedupe/recursion: a
	// crafted node claiming unbounded parents made dedupe
	// allocate a map of that size and the loop below iterate
	// every entry (each a budget check at best) under no cap.
	// The root parent, if present, is explored first (it is
	// the membership proof); unexplored parents past the cap
	// make a negative/trashed verdict uncertain, never
	// certain — an allowed proof among the explored parents
	// still stands.
	parentsTruncated := false
	if len(node.parents) > ancestryMaxNodes {
		for i, parent := range node.parents {
			if parent == root {
				node.parents[0], node.parents[i] = node.parents[i], node.parents[0]
				break
			}
		}
		node.parents = node.parents[:ancestryMaxNodes]
		parentsTruncated = true
	}
	node.parents = dedupeStrings(node.parents)
	if len(node.parents) == 0 {
		proof := proofWith(id)
		p.ancestrySetSeqVisited(stamp, id, false, gen, seq, root, proof)
		res := withinResult{certain: true, proof: proof}
		memo[id] = res
		return res
	}
	certain := !parentsTruncated
	trashed := false
	// proofCertain: every parent chain resolved definitively
	// (certain, or proven-trashed). Trash is only proven when
	// no chain is left uncertain.
	proofCertain := !parentsTruncated
	var parentProofs []proofSet
	for _, parent := range node.parents {
		res := p.withinRootInner(ctx, svc, parent, stamp, root, depth+1, visiting, memo, allowTrashed, gen, fresh, budget)
		if res.allowed {
			// Proof is this node plus the successful chain
			// only: failed sibling branches explored earlier
			// are not depended on. The positive verdict is
			// NOT stored (round 33 low): positives are never
			// read back, and storing one overwrote/evicted a
			// certain-negative entry for the same key, forcing
			// later outside-archive probes to re-walk.
			proof := proofWith(id, res.proof)
			out := withinResult{allowed: true, certain: res.certain, proof: proof}
			if out.certain {
				memo[id] = out
			}
			return out
		}
		parentProofs = append(parentProofs, res.proof)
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
	// Certain negative / proven-trashed verdicts depend on
	// every explored chain.
	proof := proofWith(id, parentProofs...)
	if certain && !allowTrashed {
		p.ancestrySetSeqVisited(stamp, id, false, gen, seq, root, proof)
	}
	out := withinResult{certain: certain, trashed: trashed, trashedCertain: trashed && proofCertain, proof: proof}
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

// errArchiveRootChanged means the archive root changed while a
// descendant walk was stopping at the old root: a negative
// answer computed against it must not be served under the new
// root. Callers fail closed.
var errArchiveRootChanged = errors.New("archive root changed during ancestry walk")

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

// IsDescendantOfAnyFresh reports whether id is, or sits below, ANY
// of ancestorIDs (round 12 H1: the folder-delete registry check
// must walk the item's whole ancestor chain against every
// registered tree root, not just exact-match the item/destination
// id). One fresh parents walk serves the whole set.
func (p *Pool) IsDescendantOfAnyFresh(ctx context.Context, svc *gdrive.Service, ancestorIDs []string, id string, stamp HealthStamp) (bool, error) {
	set := make(map[string]bool, len(ancestorIDs))
	for _, a := range ancestorIDs {
		if a != "" {
			set[a] = true
		}
	}
	if len(set) == 0 {
		return false, nil
	}
	return p.isDescendantMatch(ctx, svc, func(s string) bool { return set[s] }, id, stamp, true)
}

// IsDescendantOfFreshFunc is IsDescendantOfAnyFresh with a
// predicate instead of an ancestor set: match is consulted for
// id itself and for every node/parent the fresh walk reaches
// (O(depth) calls on a chain, no set copy — the caller can
// answer from a live registry index instead of materializing
// every registered root per check). Semantics are otherwise
// identical: the walk stops at the archive root, one failed
// branch does not abort the search for a proof, a parent that
// matches proves descent even at/past the depth cap, and a
// stale stamp or a root change during the walk voids a
// negative answer. A nil match matches nothing. match must be
// safe to call repeatedly and should be a pure lookup: it may
// be consulted more than once for the same id (as a parent,
// then as a node).
func (p *Pool) IsDescendantOfFreshFunc(ctx context.Context, svc *gdrive.Service, id string, stamp HealthStamp, match func(string) bool) (bool, error) {
	if match == nil {
		return false, nil
	}
	return p.isDescendantMatch(ctx, svc, match, id, stamp, true)
}

func (p *Pool) isDescendantOrSelf(ctx context.Context, svc *gdrive.Service, ancestorID, id string, stamp HealthStamp, fresh bool) (bool, error) {
	return p.isDescendantMatch(ctx, svc, func(s string) bool { return s == ancestorID }, id, stamp, fresh)
}

func (p *Pool) isDescendantMatch(ctx context.Context, svc *gdrive.Service, match func(string) bool, id string, stamp HealthStamp, fresh bool) (result bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, ancestryWalkTimeout)
	defer cancel()
	// The walk stops at the archive root (below): ancestors
	// ABOVE the root are outside the archive and can neither
	// prove nor disprove descent from a registered tree root
	// inside it — walking past the root wasted Drive calls
	// and could false-positive on an id above the archive.
	root := ""
	if p.cfg != nil {
		root = p.cfg.RootFolderID()
	}
	// Grant change during the walk voids the answer (old
	// grant's visibility); fail closed like any walk error.
	// A root change voids a NEGATIVE answer the same way
	// (the walk stopped at the old root); a proven positive
	// is real ancestry under any root and stands.
	defer func() {
		if err == nil && !p.stampCurrent(stamp) {
			result, err = false, errStaleHealthStamp
		} else if err == nil && !result && p.cfg != nil &&
			p.cfg.RootFolderID() != root {
			result, err = false, errArchiveRootChanged
		}
	}()
	// visited tracks, per node, the shallowest depth at which
	// it was successfully expanded (parents fetched) and the
	// shallowest depth at which an expansion attempt failed
	// (fetch error, deadline, node budget). Depth matters: a
	// node first reached at/past the depth cap is unresolved
	// there — its parents were fetched and match-checked but
	// not explored — so reaching it again via a shallower
	// path must RE-expand it (queueing its parents at the
	// shallower depth), not skip it as visited. The old
	// depth-agnostic visited set skipped that re-expansion
	// and reported errAncestryTooDeep for a chain the
	// shallower path fully resolved. Re-expansion is bounded:
	// depths strictly decrease per node (at most
	// ancestryMaxDepth+1 expansions of one node) and every
	// expansion still takes from the shared node budget, so
	// total expansions never exceed ancestryMaxNodes.
	type visitState struct {
		depth     int  // shallowest successful expansion
		fetched   bool // depth is valid
		failDepth int  // shallowest failed expansion attempt
		failed    bool // failDepth is valid
	}
	visited := map[string]visitState{}
	type frame struct {
		id    string
		depth int
	}
	stack := []frame{{id, 0}}
	budget := &ancestryBudget{remaining: ancestryMaxNodes}
	// unresolved records, per node, a branch that could not
	// be fully explored (Drive error, depth/node cap,
	// deadline). One bad branch must not abort the walk:
	// another parent chain may still PROVE descent, and a
	// proof blocks the caller regardless of the failed
	// branch. The error is only reported when no proof was
	// found and at least one branch stayed unresolved (fail
	// closed, never a false "not a descendant"). Entries are
	// per node so a shallower re-expansion that resolves a
	// previously capped/failed node clears exactly its own
	// entry instead of leaving a stale walk-wide error.
	unresolved := map[string]error{}
	var unresolvedOrder []string // first-record order, for a deterministic final error
	setUnresolved := func(node string, e error) {
		if _, ok := unresolved[node]; !ok {
			unresolvedOrder = append(unresolvedOrder, node)
		}
		unresolved[node] = e
	}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if match(cur.id) {
			return true, nil
		}
		if cur.id == root && root != "" {
			continue // archive root: branch resolved, stop here
		}
		st := visited[cur.id]
		if (st.fetched && st.depth <= cur.depth) ||
			(st.failed && st.failDepth <= cur.depth) {
			continue // already expanded (or failed) at this depth or shallower
		}
		// Deadline + node budget at every expansion: cached
		// nodes never touch Drive, so the context would
		// otherwise go unobserved for a whole cache-hit walk.
		// On either limit the branch is unresolved, but the
		// remaining stack is still scanned for a proof node
		// (match needs no fetch). A node already fetched once
		// keeps its earlier verdict state: if its subtree was
		// resolved, a redundant shallower re-expansion hitting
		// the limit must not manufacture an error, and if a
		// descendant branch is unresolved that entry already
		// fails the walk closed.
		if ctxErr := ctx.Err(); ctxErr != nil {
			visited[cur.id] = visitState{depth: st.depth, fetched: st.fetched, failDepth: cur.depth, failed: true}
			if !st.fetched {
				setUnresolved(cur.id, ctxErr)
			}
			continue
		}
		if !budget.take() {
			visited[cur.id] = visitState{depth: st.depth, fetched: st.fetched, failDepth: cur.depth, failed: true}
			if !st.fetched {
				setUnresolved(cur.id, errAncestryTooLarge)
			}
			continue
		}
		parents, ferr := p.cachedParentsMode(ctx, svc, cur.id, stamp, fresh)
		if ferr != nil {
			visited[cur.id] = visitState{depth: st.depth, fetched: st.fetched, failDepth: cur.depth, failed: true}
			if !st.fetched {
				setUnresolved(cur.id, ferr)
			}
			continue
		}
		visited[cur.id] = visitState{depth: cur.depth, fetched: true, failDepth: st.failDepth, failed: st.failed}
		// A parent that matches proves descent even when this
		// node sits at/past the depth cap or claims more
		// parents than the walk budget: check match over the
		// raw list before any cap truncates it. (An ancestor
		// exactly one level above the depth cap used to answer
		// errAncestryTooDeep instead of true.)
		for _, parent := range parents {
			if match(parent) {
				return true, nil
			}
		}
		if cur.depth >= ancestryMaxDepth {
			if len(parents) > 0 {
				// Unexplored parents beyond the cap could
				// still lead to a match: unresolved, not a
				// proven negative. A shallower re-expansion
				// of this node clears the entry below.
				setUnresolved(cur.id, errAncestryTooDeep)
			} else {
				delete(unresolved, cur.id)
			}
			continue
		}
		if len(parents) > ancestryMaxNodes {
			// One node claiming more parents than the whole
			// walk budget: explore a bounded prefix (a proof
			// may still surface) and mark the rest
			// unresolved instead of growing the stack — and
			// the dedupe map — without bound.
			parents = parents[:ancestryMaxNodes]
			setUnresolved(cur.id, errAncestryTooLarge)
		} else {
			// This node itself is fully explored at this
			// depth; any earlier capped/failed entry for it
			// is resolved. (Parent branches record their
			// own entries when popped.)
			delete(unresolved, cur.id)
		}
		for _, parent := range dedupeStrings(parents) {
			if parent == root && root != "" {
				continue // resolved at the root; do not queue it
			}
			// Bound the stack (round 33 low): the node budget
			// caps expansions, but each expansion could queue
			// up to ancestryMaxNodes parents, so a crafted
			// multi-parent DAG grew the stack toward
			// budget*parents frames. Parents past the bound
			// stay unexplored and the branch is unresolved
			// (fail closed), never a false negative. A match
			// among them was already proven above over the
			// raw parents list.
			if len(stack) >= ancestryMaxNodes*4 {
				setUnresolved(cur.id, errAncestryTooLarge)
				continue
			}
			// Queue unless already expanded/failed at this
			// depth or shallower; a deeper prior expansion
			// (e.g. capped) must not block the shallower
			// path from resolving the parent.
			if pst, ok := visited[parent]; ok &&
				((pst.fetched && pst.depth <= cur.depth+1) ||
					(pst.failed && pst.failDepth <= cur.depth+1)) {
				continue
			}
			stack = append(stack, frame{parent, cur.depth + 1})
		}
	}
	for _, node := range unresolvedOrder {
		if e, ok := unresolved[node]; ok {
			return false, e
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
	if len(in) <= 8 {
		// Parents lists are almost always tiny: a linear
		// scan avoids the map allocation entirely.
		out := in[:0]
		for _, v := range in {
			dup := false
			for _, kept := range out {
				if kept == v {
					dup = true
					break
				}
			}
			if !dup {
				out = append(out, v)
			}
		}
		return out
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
