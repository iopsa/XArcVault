package handlers

import (
	"context"
	"errors"
	"log"
	"math"
	"math/rand/v2"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/googleapi"
)

// checkDestFolder verifies a destination/parent folder: inside the archive
// subtree, not trashed (itself or via an ancestor), and actually a folder.
// The configured root skips the mimeType probe (it is a folder by
// configuration, and some pooled accounts cannot read the root node itself).
// Returns (status, detail, ok); detail is client-safe.
func checkDestFolder(ctx context.Context, cfg *config.Config, pool *drive.Pool, svc *gdrive.Service, id string, stamp drive.HealthStamp) (int, string, bool) {
	return checkDestFolderMode(ctx, cfg, pool, svc, id, stamp, false)
}

// checkDestFolderFresh is checkDestFolder with fresh (uncached) Drive
// reads, for re-verification after a wait.
func checkDestFolderFresh(ctx context.Context, cfg *config.Config, pool *drive.Pool, svc *gdrive.Service, id string, stamp drive.HealthStamp) (int, string, bool) {
	return checkDestFolderMode(ctx, cfg, pool, svc, id, stamp, true)
}

func checkDestFolderMode(ctx context.Context, cfg *config.Config, pool *drive.Pool, svc *gdrive.Service, id string, stamp drive.HealthStamp, fresh bool) (int, string, bool) {
	var verdict drive.ArchiveVerdict
	if fresh {
		verdict = pool.CheckWithinArchiveRootFresh(ctx, svc, id, stamp)
	} else {
		verdict = pool.CheckWithinArchiveRoot(ctx, svc, id, stamp)
	}
	if verdict.Trashed {
		return http.StatusGone, "Destination folder is in the trash.", false
	}
	if verdict.Uncertain {
		return http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.", false
	}
	if !verdict.Allowed {
		return http.StatusForbidden, "Destination folder is outside the archive.", false
	}
	if id != cfg.RootFolderID() {
		// NodeInfo (cached) even in fresh mode: the verdict
		// walk above just re-read this very node fresh and
		// refreshed the metadata cache with it, so a second
		// fresh Get of the same node was a duplicate Drive
		// call on every rename/move/CreateFolder/upload
		// recheck. A cache miss (evicted/cleared between the
		// two) still fetches, and a newer entry written by a
		// concurrent walk is fresher, never staler, than the
		// verdict's own read.
		info, err := pool.NodeInfo(ctx, svc, id, stamp)
		if err != nil {
			log.Printf("Failed to verify destination folder %s: %s", logRef(id), logErrStatus(err))
			return http.StatusBadGateway, "Failed to verify the destination folder.", false
		}
		if info.Trashed {
			return http.StatusGone, "Destination folder is in the trash.", false
		}
		if !info.IsFolder {
			return http.StatusBadRequest, "Destination is not a folder.", false
		}
	}
	return 0, "", true
}

// driveCallTimeout bounds one Drive mutation call (delete/restore/rename)
// so a hung Google request cannot pin the handler indefinitely.
const driveCallTimeout = 30 * time.Second

// driveErrorStatus maps a Drive mutation failure to a client status
// where the upstream verdict is distinguishable (L14): a definitive
// 404/403 from Google stays 404/403; everything else (401 dead grant,
// 429 quota, 5xx, network/timeout) is an upstream failure, 502 —
// never a generic 500 that hides whether the file exists.
func driveErrorStatus(err error) int {
	var gerr *googleapi.Error
	if errors.As(err, &gerr) {
		switch gerr.Code {
		case http.StatusNotFound:
			return http.StatusNotFound
		case http.StatusForbidden:
			return http.StatusForbidden
		}
	}
	return http.StatusBadGateway
}

// retryAfterHeader is a Retry-After value of base seconds plus
// 0-2s jitter (round 33 low): a fixed value made every client
// that hit the same transient wall retry in lockstep.
func retryAfterHeader(base int) string {
	return strconv.Itoa(base + rand.IntN(3))
}

// folderCreateLocks serializes find-or-create per (parent, name) so two
// parallel upload queues ensuring the same directory cannot both miss
// the search and create duplicates, while unrelated folders proceed in
// parallel (round 10: the old single global slot made different trees
// queue behind each other). Each key is a 1-slot channel so acquisition
// can time out; entries are refcounted and removed when idle.
var folderCreateLocks = struct {
	sync.Mutex
	byKey map[string]*folderCreateLock
}{byKey: map[string]*folderCreateLock{}}

type folderCreateLock struct {
	slot chan struct{}
	refs int
}

// folderCreateWaitTimeout bounds waiting for the find-or-create slot;
// folderCreateCallTimeout is the SINGLE deadline for the recheck +
// find + create performed while holding it, so one holder can block
// the slot for at most that long in total. Vars so tests can shrink
// them.
var (
	folderCreateWaitTimeout = 30 * time.Second
	folderCreateCallTimeout = 30 * time.Second
)

// acquireFolderCreate takes the (parent, name) find-or-create slot or
// gives up on timeout / caller cancellation. Returns the release func.
func acquireFolderCreate(ctx context.Context, parentID, name string) (func(), bool) {
	key := parentID + "\x00" + name
	folderCreateLocks.Lock()
	lk, ok := folderCreateLocks.byKey[key]
	if !ok {
		lk = &folderCreateLock{slot: make(chan struct{}, 1)}
		folderCreateLocks.byKey[key] = lk
	}
	lk.refs++
	folderCreateLocks.Unlock()
	releaseRef := func() {
		folderCreateLocks.Lock()
		lk.refs--
		if lk.refs == 0 {
			delete(folderCreateLocks.byKey, key)
		}
		folderCreateLocks.Unlock()
	}
	timer := time.NewTimer(folderCreateWaitTimeout)
	defer timer.Stop()
	select {
	case lk.slot <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-lk.slot; releaseRef() }) }, true
	case <-timer.C:
		releaseRef()
		return nil, false
	case <-ctx.Done():
		releaseRef()
		return nil, false
	}
}

// CreateFolder mirrors POST /api/folder: auth at route,
// text fields (name, parent_id), subtree verification, files.create.
//
// It is find-or-create: when a non-trashed folder with the same name already
// exists under the parent, that folder is returned instead of a duplicate.
// This is the backend contract the upload queue's ensureArchiveFolder()
// relies on when recreating a dropped directory tree (its client-side cache
// alone cannot dedupe across reloads/queues).
func CreateFolder(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		name := sanitizeName(trim(body["name"]))
		parentID := body["parent_id"]
		target := parentID
		if target == "" {
			target = cfg.RootFolderID()
		}

		if target == rootPlaceholder || target == "" {
			writeErr(w, http.StatusBadRequest, "ROOT_FOLDER_ID is not configured yet.")
			return
		}
		if name == "" {
			writeErr(w, http.StatusBadRequest, "Invalid folder name.")
			return
		}
		if !isValidDriveID(target) {
			writeErr(w, http.StatusBadRequest, "Invalid parent_id.")
			return
		}

		if pool.Size() == 0 && pool.ReloadDirty() {
			// Like ListFiles/Download/Upload (round 9 M8): a
			// failed reload can leave the pool empty while
			// accounts exist on disk — retry it (throttled,
			// dirty-aware) before declaring none connected,
			// instead of 503ing every folder creation until
			// some other route happens to reload.
			boundedReload(r.Context(), pool.ReloadThrottled)
		}
		client, stamp, err := pool.PrimaryClientStamped()
		if err != nil {
			log.Printf("CreateFolder: no primary client: %s", logErrStatus(err))
			writeErr(w, http.StatusServiceUnavailable, "No Google Drive account is connected yet.")
			return
		}

		if blocked, berr := folderDeleteBlocks(r.Context(), pool, client, stamp, target); berr != nil {
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		} else if blocked {
			writeErr(w, http.StatusConflict, "That folder is being deleted. Try again shortly.")
			return
		}
		if status, detail, ok := checkDestFolder(r.Context(), cfg, pool, client, target, stamp); !ok {
			// Keep the historical wording for the outside-archive case.
			if status == http.StatusForbidden {
				detail = "Parent folder is outside the archive."
			}
			writeErr(w, status, detail)
			return
		}

		releaseFolderCreate, ok := acquireFolderCreate(r.Context(), target, name)
		if !ok {
			// Distinct code + Retry-After so the panel retries this
			// transient busy state (find-or-create is idempotent)
			// instead of failing the upload/manual creation; other
			// 503s (no account connected) are not retried.
			w.Header().Set("Retry-After", retryAfterHeader(5))
			writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
				"detail": "Folder creation is busy. Try again shortly.",
				"code":   "folder_create_busy",
			})
			return
		}
		defer releaseFolderCreate()
		// ONE deadline for everything done while holding the slot —
		// destination recheck, find, and create — so the slot's
		// worst-case hold time is folderCreateCallTimeout total, not
		// that per phase. The frontend retry budget is sized
		// against wait+hold (see FOLDER_CREATE_RETRY_BUDGET_MS in
		// app.js).
		callCtx, cancelCall := context.WithTimeout(r.Context(), folderCreateCallTimeout)
		defer cancelCall()
		// Re-verify the destination AFTER acquiring the slot, with
		// fresh reads and the current primary client: while this
		// request queued (up to folderCreateWaitTimeout) the parent
		// may have been trashed/moved out of the archive, the root
		// may have changed, or the pool may have reloaded — the
		// pre-queue check describes a moment that no longer exists.
		client, stamp, err = pool.PrimaryClientStamped()
		if err != nil {
			log.Printf("CreateFolder: no primary client after slot acquire: %s", logErrStatus(err))
			writeErr(w, http.StatusServiceUnavailable, "No Google Drive account is connected yet.")
			return
		}
		// Ancestor-chain recheck immediately before the
		// find/create mutation (round 12 H1): the parent may
		// sit below a tree whose delete started while this
		// request queued for the slot. Round 13 M1: the check
		// and the find/create mutation are atomic against a
		// delete claim registering (mutationGate): the check
		// runs outside the gate, but if the claim registry
		// changed since (generation), it is re-run outside
		// the gate (lockMutationGateChecked, round 14 M1),
		// whose read side is then held across find/create. A delete claim therefore either
		// registered first (this create 409s) or waits for
		// the create to land and enumerates it.
		if blocked, berr := folderDeleteBlocks(callCtx, pool, client, stamp, target); berr != nil {
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		} else if blocked {
			writeErr(w, http.StatusConflict, "That folder is being deleted. Try again shortly.")
			return
		}
		if status, detail, ok := checkDestFolderFresh(callCtx, cfg, pool, client, target, stamp); !ok {
			if status == http.StatusForbidden {
				detail = "Parent folder is outside the archive."
			}
			writeErr(w, status, detail)
			return
		}
		destVerdictAt := time.Now()
		releaseGate, blocked, berr := lockMutationGateChecked(callCtx, pool, client, stamp, target)
		if berr != nil {
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		} else if blocked {
			writeErr(w, http.StatusConflict, "That folder is being deleted. Try again shortly.")
			return
		}
		defer releaseGate()
		// Round 35 low: destination re-verdict inside the
		// gate when it aged queued behind a delete claim.
		if time.Since(destVerdictAt) >= deleteVerdictFreshWindow {
			walkCtx, cancelWalk := inGateWalkCtx(callCtx)
			status, detail, ok := checkDestFolderFresh(walkCtx, cfg, pool, client, target, stamp)
			cancelWalk()
			if !ok {
				if status == http.StatusForbidden {
					detail = "Parent folder is outside the archive."
				}
				writeErr(w, status, detail)
				return
			}
		}
		// Find first: an existing same-name folder under this parent wins.
		query := "'" + escapeDriveQueryValue(target) + "' in parents" +
			" and name = '" + escapeDriveQueryValue(name) + "'" +
			" and mimeType = '" + drive.FolderMimeType + "' and trashed = false"
		existing, err := client.Files.List().
			Q(query).
			PageSize(10).
			Fields("files(id, name)").
			OrderBy("createdTime").
			SupportsAllDrives(true).
			IncludeItemsFromAllDrives(true).
			Context(callCtx).Do()
		if err != nil {
			pool.HandleAuthError(stamp, err)
			log.Printf("Failed to search for existing folder %s: %s", logRef(name), logErrStatus(err))
			writeErr(w, driveErrorStatus(err), "Failed to create the folder.")
			return
		}
		for _, f := range existing.Files {
			if f != nil && f.Id != "" {
				// Round 33 low: the same-name folder may
				// itself be the top of a tree delete in
				// progress (its parent target is not
				// delete-blocked, so the checks above
				// cannot see it). Returning it as success
				// would hand the caller a folder about
				// to vanish; answer the same 409 as a
				// blocked destination.
				if folderDeleteInProgress(f.Id) {
					writeErr(w, http.StatusConflict, "That folder is being deleted. Try again shortly.")
					return
				}
				resp := folderCreatedResponse{
					Status:   "success",
					Folder:   map[string]string{"id": f.Id, "name": f.Name},
					Existing: true,
				}
				writeJSON(w, http.StatusOK, resp)
				return
			}
		}

		folder, err := client.Files.Create(&gdrive.File{
			Name:     name,
			MimeType: drive.FolderMimeType,
			Parents:  []string{target},
		}).Fields("id, name").SupportsAllDrives(true).Context(callCtx).Do()
		if err != nil {
			pool.HandleAuthError(stamp, err)
			log.Printf("Failed to create folder %s: %s", logRef(name), logErrStatus(err))
			if isTransientDriveError(err) {
				// Ambiguous: the folder may have been
				// created despite the error. Drop the
				// parent's cached metadata so listings
				// re-read instead of serving a snapshot
				// that predates a possibly-landed folder.
				pool.MetaDelete(target)
			}
			writeErr(w, driveErrorStatus(err), "Failed to create the folder.")
			return
		}
		pool.MarkInArchive(folder.Id)
		auditLog(cfg, "create_folder", name+" in "+target)
		writeJSON(w, http.StatusOK, folderCreatedResponse{
			Status: "success",
			Folder: map[string]string{"id": folder.Id, "name": folder.Name},
		})
	})
}

type folderCreatedResponse struct {
	Status   string            `json:"status"`
	Folder   map[string]string `json:"folder"`
	Existing bool              `json:"existing,omitempty"`
}

func trim(s string) string {
	return strings.TrimSpace(s)
}

// DeleteFile handles DELETE /api/files/:file_id: PERMANENT delete
// (user decision 2026-12-18 — quota freed immediately, no trash, no
// undo; login + confirm dialog only, no step-up). Folders are emptied
// first: every descendant is deleted via its OWNER account, because
// Google only permanently deletes descendants owned by the deleting
// account and moves other owners' files to their My Drive root
// (round 10 H1 — quota leak + files lost from the archive).
// The archive root and already-trashed items (or items under a trashed
// ancestor) are rejected.
func DeleteFile(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileID := r.PathValue("file_id")
		if !isValidDriveID(fileID) {
			writeErr(w, http.StatusBadRequest, "Invalid file_id.")
			return
		}
		if fileID == cfg.RootFolderID() {
			writeErr(w, http.StatusForbidden, "The archive root folder cannot be deleted.")
			return
		}
		// Round 37 M1: the 28-minute overall cap anchors at
		// handler entry and binds EVERYTHING below -- owner
		// lookup, ancestry verdict, registry check and the
		// folder path's pre-claim proofs previously ran on
		// the bare request ctx before the cap started, so
		// the handler could pass the panel wait by the
		// whole pre-claim proof time (~100s worst case).
		overallDeadline := time.Now().Add(deleteOverallTimeout)
		overallCtx, overallCancel := context.WithDeadline(r.Context(), overallDeadline)
		defer overallCancel()

		found := pool.FindFileOwner(overallCtx, fileID)
		if found == nil {
			// Fallback: maybe a new account was connected meanwhile.
			// Throttled to prevent quota amplification.
			if boundedReload(overallCtx, pool.ReloadThrottled) {
				found = pool.FindFileOwner(overallCtx, fileID)
			}
		}
		if found == nil {
			if poolScanMayBeTransient(pool) {
				writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
				return
			}
			writeErr(w, http.StatusNotFound, "File not found in the storage pool.")
			return
		}
		if found.File != nil && found.File.Trashed {
			writeErr(w, http.StatusGone, "File is already in the trash.")
			return
		}

		// Only files inside the archive subtree may be deleted.
		// Fresh (uncached) ancestry: a cached verdict must not let a
		// file moved out of the archive since be deleted (TOCTOU).
		verdict := pool.CheckWithinArchiveRootFresh(overallCtx, found.Service, fileID, found.Stamp)
		verdictAt := time.Now()
		if verdict.Trashed {
			writeErr(w, http.StatusGone, "File is in the trash.")
			return
		}
		if verdict.Uncertain {
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		}
		if !verdict.Allowed {
			writeErr(w, http.StatusForbidden, "File is outside the archive.")
			return
		}

		// Ancestor-chain registry check (round 12 H1/M1): an
		// item inside a deleting tree — file or subfolder —
		// must not be deleted separately mid-tree-delete.
		if blocked, berr := folderDeleteBlocks(overallCtx, pool, found.Service, found.Stamp, fileID); berr != nil {
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		} else if blocked {
			writeErr(w, http.StatusConflict, "That folder is already being deleted.")
			return
		}
		isFolder := found.File != nil && found.File.MimeType == drive.FolderMimeType
		if isFolder {
			deleteFolderTreeDeadline(cfg, pool, w, r, fileID, found, overallDeadline)
			return
		}
		// Round 13 M1: check+delete atomic against a tree-delete
		// claim registering. The folder path claims instead and
		// must never hold the read side.
		releaseGate, blocked, berr := lockMutationGateChecked(overallCtx, pool, found.Service, found.Stamp, fileID)
		if berr != nil {
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		} else if blocked {
			writeErr(w, http.StatusConflict, "That folder is already being deleted.")
			return
		}
		defer releaseGate()
		// Round 33 M6 / round 34 low: repeat the fresh
		// ancestry verdict INSIDE the gate only when the
		// pre-gate verdict has aged (gate/registry check
		// queued behind a delete claim): a file moved out
		// of the archive in that window must not be
		// deleted from its new home. When the gate was
		// acquired immediately, the second fresh walk
		// (held under the gate read side, stalling claim
		// writers) bought nothing.
		if time.Since(verdictAt) >= deleteVerdictFreshWindow {
			walkCtx, cancelWalk := inGateWalkCtx(overallCtx)
			verdict = pool.CheckWithinArchiveRootFresh(walkCtx, found.Service, fileID, found.Stamp)
			cancelWalk()
		}
		if verdict.Trashed {
			writeErr(w, http.StatusGone, "File is in the trash.")
			return
		}
		if verdict.Uncertain {
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		}
		if !verdict.Allowed {
			writeErr(w, http.StatusForbidden, "File is outside the archive.")
			return
		}
		quotaSnap := pool.SnapshotQuotaForDelete(found.Email)
		delCtx, delCancel := context.WithTimeout(overallCtx, driveCallTimeout)
		err := found.Service.Files.Delete(fileID).SupportsAllDrives(true).Context(delCtx).Do()
		delCancel()
		if err != nil {
			pool.HandleAuthError(found.Stamp, err)
			if !isOwnerResult(found, fileID, pool) {
				writeErr(w, http.StatusForbidden, "This file is owned by an account outside the storage pool, so it cannot be deleted here.")
				return
			}
			log.Printf("Failed to delete %s: %s", logRef(fileID), logErrStatus(err))
			// A 404 means it is already gone: drop stale caches
			// so listings/lookups stop resurrecting it. A
			// transient error is ambiguous (the delete may
			// have landed): drop the same caches plus the
			// quota snapshot instead of serving pre-delete
			// state until TTL (round 33 low).
			if driveErrorStatus(err) == http.StatusNotFound || isTransientDriveError(err) {
				pool.AncestryDelete(fileID)
				pool.MetaDelete(fileID)
				drive.FindCacheDelete(fileID)
				pool.InvalidateQuota(found.Email)
			}
			writeErr(w, driveErrorStatus(err), "Failed to delete the file.")
			return
		}
		pool.AncestryDelete(fileID)
		pool.MetaDelete(fileID)
		drive.FindCacheDelete(fileID)
		// Round 34 quota: credit freed bytes against the
		// cached quota without cancelling pending
		// deductions/invalidating (double-count, see
		// drive.CreditQuotaAfterDeleteSnapshot). Only when the
		// acting account is a proven owner -- crediting
		// another account would over-admit uploads there.
		credited := false
		if found.File != nil && fileOwnedByEmail(found.File, found.Email) {
			freed := found.File.Size
			if found.File.QuotaBytesUsed > freed {
				freed = found.File.QuotaBytesUsed
			}
			credited = pool.CreditQuotaAfterDeleteSnapshot(found.Email, freed, quotaSnap)
		}
		if !credited {
			pool.InvalidateQuota(found.Email)
		}
		log.Printf("Permanently deleted %s on account %s", logRef(fileID), logRef(found.Email))
		auditLogReq(cfg, r, "delete", fileID+" via "+found.Email)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"account": found.Email,
			"message": "Deleted permanently. Storage quota freed.",
		})
	})
}

// Bounds for recursive folder delete. Enumeration beyond the cap is
// refused BEFORE anything is deleted (honest failure, no partial
// orphaning); the overall deadline is generous because thousands of
// per-owner deletes legitimately take minutes, and it runs detached
// from client disconnect so a closed tab cannot strand a half-emptied
// folder. Vars so tests can shrink them.
//
// deleteParallelism (round 13 M5): 8 workers could not delete a
// max-size tree inside the 5-minute deadline — 10000 descendants
// need ~20000 Drive calls (parentage recheck + delete, plus an
// empty-check list per folder), and at ~250ms per call 8 workers
// need >10 minutes. 32 workers bring that to ~3 minutes while
// staying under Drive's per-user query quota at realistic
// latencies; transient 429/5xx answers are retried with backoff
// (retryTransientDriveOp) instead of failing the level, which
// also self-throttles if Google pushes back.
var (
	maxDeleteDescendants = 10000
	folderDeleteTimeout  = 5 * time.Minute
	// deleteOverallTimeout caps the WHOLE folder delete
	// (pre-claim proofs, enumeration, verification,
	// cross-checks, delete phases, top delete) from
	// handler entry (round 36 medium). Previously
	// enumeration got its own 5 minutes and the adaptive
	// phase deadline then added up to 25 more, so the
	// total could pass the panel's 30-minute delete wait
	// and the client gave up on a delete that later
	// reported success. 28 minutes leaves response
	// margin inside that wait; expiry mid-delete is an
	// honest partial, expiry before it deletes nothing.
	deleteOverallTimeout = 28 * time.Minute
	deleteParallelism    = 32
	// deleteCircuitThreshold: consecutive systemic failures
	// that trip the runNodes circuit breaker (round 14 M3).
	deleteCircuitThreshold = 16
	// deleteSubBatchSize / deleteReverifyInterval (round 33
	// HIGH): the delete phase runs in sub-batches and
	// re-verifies folder chains + top parentage between
	// them (at most once per interval), so a subtree/top
	// moved out DURING the delete phase leaves the delete
	// set instead of being emptied in its new home. The
	// pre-delete verification alone left a minutes-long
	// window on large trees.
	deleteSubBatchSize     = 128
	deleteReverifyInterval = 2 * time.Second
	// deleteReverifyMaxInterval caps the adaptive reverify
	// interval (round 34 H1, tightened round 35 H3): batch
	// chain verification (round 35) made one reverify cheap
	// (chunked OR-parents listings instead of one GET per
	// folder), so the interval scale drops from 4x cost /
	// 45s cap to 2x cost / 20s cap and the move-out window
	// shrinks with it.
	deleteReverifyMaxInterval = 20 * time.Second
	// deleteReverifyItemTrigger forces a reverify after this
	// many items deleted since the last one even when the
	// interval has not elapsed (round 34 medium, lowered
	// round 35 H3 from 1024): at tiny Drive latencies the
	// time trigger alone let >1000 files delete before the
	// first reverify. The trigger is cost-gated in due():
	// it only fires once at least one reverify-cost worth
	// of delete time has elapsed, so an expensive reverify
	// (per-folder fallback) cannot dominate wall time.
	deleteReverifyItemTrigger = 256
	// cannotSeeCacheTTL / cannotSeeFinalTTL (round 38
	// M3): a cannot-see verdict is a visibility snapshot,
	// not a permanent fact -- sharing can change mid-
	// delete, after which the newly-visible account may
	// be the only one that can see a child added into
	// the folder. General passes (enumeration, chain
	// verify, pre-checks) may filter on a verdict up to
	// cannotSeeCacheTTL old; the FINAL cross-check for a
	// folder sub-batch (and the top folder) only filters
	// on verdicts younger than cannotSeeFinalTTL, older
	// ones are re-probed per-folder before those folders
	// delete. Vars so tests can shrink them.
	cannotSeeCacheTTL = 10 * time.Minute
	cannotSeeFinalTTL = 90 * time.Second
	// deletePhaseEstimateSlack is the flat slack in the
	// estimate's deadline figure (kept for reporting /
	// tests; round 38 M1 the phase ctx itself is the
	// overall deadline from the start). Var so tests can
	// shrink it.
	deletePhaseEstimateSlack = time.Minute
)

// deleteReverifyScheduler decides when the delete phase
// re-verifies folder chains (round 34 H1). The round-33 fixed
// 2s interval re-verified EVERY remaining folder (1 GET each)
// after every 128-file chunk that took >=2s: a 1000-folder /
// 9000-file tree at 250ms/call spent ~554s on reverify alone
// and timed out at 5 minutes. Now the interval scales with
// the measured cost of the last reverify (interval >= 4x
// cost, so reverify is at most ~33% of delete-phase wall
// time; round 35 batch verification keeps the cost itself
// small), capped so the move-out window stays bounded, and
// only ancestors of remaining items are re-verified (see
// neededAncestorFolders). An item-count trigger bounds the
// window at very low latencies where chunks finish fast.
type deleteReverifyScheduler struct {
	lastVerify time.Time
	lastCost   time.Duration
	itemsSince int
	// itemTrigger is the adaptive item-count trigger
	// (round 37 low): 0 means deleteReverifyItemTrigger.
	// record() doubles it (to a cap) when a reverify
	// proves expensive, so an expensive needed-ancestor
	// verify cannot dominate wall time, and resets it
	// when verifies are cheap again.
	itemTrigger int
}

func (sch *deleteReverifyScheduler) trigger() int {
	if sch.itemTrigger > 0 {
		return sch.itemTrigger
	}
	return deleteReverifyItemTrigger
}

func (sch *deleteReverifyScheduler) interval() time.Duration {
	iv := deleteReverifyInterval
	if scaled := 2 * sch.lastCost; scaled > iv {
		iv = scaled
	}
	if iv > deleteReverifyMaxInterval && deleteReverifyMaxInterval > 0 {
		iv = deleteReverifyMaxInterval
	}
	// Round 39 low: the honest move-out window is
	// interval + one sub-batch in flight + the reverify
	// itself, not the interval alone. When the reverify
	// cost is a large share of the cap, shrink the
	// interval so interval+cost stays near the cap
	// (floored at the base interval so reverify cannot
	// dominate wall time); dueWithin() below additionally
	// pulls the reverify before a sub-batch that would
	// straddle the interval. At tiny latencies the
	// 256-item trigger bounds the window in items
	// instead of seconds.
	if deleteReverifyMaxInterval > 0 && sch.lastCost > 0 {
		if budget := deleteReverifyMaxInterval - sch.lastCost; budget < iv {
			iv = budget
			if iv < deleteReverifyInterval {
				iv = deleteReverifyInterval
			}
		}
	}
	return iv
}

// dueWithin reports whether a reverify should run BEFORE
// a sub-batch projected to take horizon, because the
// interval would expire during that batch (round 39
// low): checking only between batches let the window
// grow by a whole sub-batch duration past the interval
// cap on every cycle.
func (sch *deleteReverifyScheduler) dueWithin(now time.Time, horizon time.Duration) bool {
	if sch.due(now) {
		return true
	}
	if horizon <= 0 || deleteReverifyInterval <= 0 {
		return false
	}
	// Round 40 low: just reverified (the post-chunk due()
	// reverify in the file loop) and the next chunk alone
	// spans the interval at high latency (>=~2.5s/call a
	// 128-file chunk takes ~20s): the straddle check then
	// fired a second reverify with no deletes between.
	// A pre-chunk reverify only gains the age already
	// accumulated, so skip it when that age is a small
	// share of the interval -- the chunk-end age is then
	// horizon + <interval/4 either way.
	if elapsed := now.Sub(sch.lastVerify); elapsed < sch.interval()/4 {
		return false
	}
	return now.Add(horizon).Sub(sch.lastVerify) >= sch.interval()
}

// due reports whether a reverify should run now. A zero/negative
// configured interval (tests) means always due.
func (sch *deleteReverifyScheduler) due(now time.Time) bool {
	if deleteReverifyInterval <= 0 {
		return true
	}
	elapsed := now.Sub(sch.lastVerify)
	// Item trigger (round 35 H3, gate fixed round 37
	// low): the old cost gate (elapsed >= lastCost)
	// combined with the 20s interval cap meant the
	// first reverify could wait the full cap -- ~1280
	// files at 250ms/call -- so the 256-item bound
	// never actually bound anything when the seeded
	// pre-verify cost was large. The gate is now the
	// 2s interval floor (or the measured cost when
	// cheaper): the item bound fires at 256 items +
	// one sub-batch in flight, and record()'s trigger
	// backoff -- not a time gate -- keeps an expensive
	// reverify from dominating wall time.
	gate := sch.lastCost
	if gate > deleteReverifyInterval {
		gate = deleteReverifyInterval
	}
	if sch.itemsSince >= sch.trigger() && elapsed >= gate {
		return true
	}
	return elapsed >= sch.interval()
}

func (sch *deleteReverifyScheduler) record(cost time.Duration, now time.Time) {
	sch.lastCost = cost
	sch.lastVerify = now
	sch.itemsSince = 0
	// Trigger backoff (round 37 low): a reverify that
	// costs far more than deleting one trigger-worth
	// of items (~4s for 256 files at 250ms/32 workers)
	// doubles the item trigger, capped, so reverify
	// stays a bounded share of wall time; a cheap
	// reverify resets it to the 256-item bound.
	switch {
	case cost > 8*time.Second:
		next := sch.trigger() * 2
		if next > 2048 {
			next = 2048
		}
		sch.itemTrigger = next
	case cost <= 2*time.Second:
		sch.itemTrigger = 0
	default:
		// Round 38 low: a medium-cost reverify decays a
		// backed-off trigger halfway back instead of
		// leaving it stuck at the doubled value for the
		// rest of the delete (the old switch only reset
		// on <=2s, so one expensive round permanently
		// widened the move-out window).
		if sch.itemTrigger > deleteReverifyItemTrigger {
			sch.itemTrigger /= 2
			if sch.itemTrigger <= deleteReverifyItemTrigger {
				sch.itemTrigger = 0
			}
		}
	}
}

// deletePhaseEstimate is the call budget for one folder
// delete (round 37 H1, revised round 38 M1/M3/M4). It
// budgets, explicitly:
//   - base deletes: files x2 (parentage + delete),
//     folders x5 (per-sub-batch parentage pre-check +
//     deleteOne parentage + empty-check via owner +
//     empty-check via top + delete);
//   - FIRST chain verify at fallback worst case through
//     the REAL union size: union x (folders + pages);
//   - FIRST cross-check cache-aware (round 38 false-413
//     model): chain verify runs first and marks every
//     union account's cannot-see folders in the shared
//     cache, so the cross-check only pays per-folder
//     fallback for the NON-union accounts; union accounts
//     list in batch chunks. Pricing both passes at full
//     fallback double-counted the union and refused
//     trees that fit;
//   - repeat cross-checks: pre-folder pass at cached-
//     batch cost, plus the per-sub-batch FINAL
//     cross-check (round 38 M3), which re-probes
//     cannot-see verdicts older than cannotSeeFinalTTL
//     per-folder. The re-probe share is the fraction of
//     the projected folder phase that runs past that TTL
//     (a phase that finishes inside it re-probes
//     nothing; a long phase re-probes most folders);
//   - reverify rounds as a scheduler-bounded share of
//     base work;
//   - pagination: children beyond the first 1000 of a
//     listing pass add pages to every pass;
//   - DEPTH serial term (round 38 M4): folder levels
//     delete strictly deepest-first, and each level
//     costs ~6 serial Drive latencies (sub-batch
//     parentage, final cross-check, parentage,
//     empty-check x2, delete) no matter how wide the
//     tree is. The old estimator divided everything by
//     the worker count, so a 10000-deep chain priced
//     like a wide tree and stalled in enumeration /
//     the folder phase on every retry. serialEst is
//     that term, beyond the parallel share already in
//     base.
//
// est is the raw 250ms/32-worker projection plus
// serialEst. Round 38 M1: the phase ctx is the OVERALL
// deadline from the start (the old under-budget phase
// deadline expired during the pre-checks at high
// latency even when the overall budget sufficed, and
// the adaptive extension only ran after the pre-checks
// it was meant to save); this estimate is now only the
// too-large pre-refusal guard (413) and the deadline
// figure is reported, not enforced as a ctx. The
// caller may scale est down by measured enumeration
// latency (scaleDown) so a fast Drive is not refused
// by a pessimistic model; it never scales up, so a
// slow Drive proceeds under the overall cap and expiry
// classifies honestly instead of refusing up front on
// a noisy measurement.
type deletePhaseEstimate struct {
	calls          int
	baseCalls      int
	crossFirst     int
	verifyFirst    int
	repeatCalls    int // cached cross-checks + final re-probe + reverify share + top + expiry
	depth          int
	serialEst      time.Duration
	est            time.Duration
	deadline       time.Duration
	remainingCalls int // work left after the pre-checks
	remainingEst   time.Duration
	// Round 39 M1/M2/M3: split so measured LISTING
	// latency only scales the listing component, the
	// final cross-check is priced at job granularity
	// (barrier waves, not calls/workers), and the
	// fallback density / re-probe / expiry terms are
	// explicit instead of worst-case-or-nothing.
	listingEst         time.Duration
	nonListingEst      time.Duration
	remainingListing   time.Duration
	remainingNonList   time.Duration
	finalCrossEst      time.Duration
	finalCrossCalls    int
	reprobeCalls       int
	expiryCalls        int
	density            float64
	verdictAgeAtFolder time.Duration
	// Round 40 M1/low: non-union accounts never probed
	// on subfolders, priced at density 1 for crossFirst
	// and the final aged re-probe; unknown-owner proof
	// GETs priced as non-listing work. Round 42 M1:
	// crossUnprobed is a density-1-EQUIVALENT account
	// count -- the full count before any sample probe,
	// or the sampled-density equivalent after one (see
	// unprobedEquivalent), so a tree every account can
	// actually see is not false-413'd forever by the
	// worst-case price. verifyUnprobed is the same
	// equivalent for union fractions.
	crossUnprobed float64
	proofCalls    int
	// Round 41 M1/M2: union accounts only partially
	// probed by enumeration (fraction sum), priced at
	// density 1 in verifyFirst; pre-folder expiry extra
	// when verdicts cross cannotSeeCacheTTL before the
	// pre-folder reverify-all + cross-check.
	verifyUnprobed       float64
	preFolderExpiryCalls int
}

// deleteModelCallLatency is the estimator's per-call
// latency model.
const deleteModelCallLatency = 250 * time.Millisecond

// deleteSerialCallsPerLevel is the serial Drive-call
// count one folder level costs regardless of width.
const deleteSerialCallsPerLevel = 6

// deleteEstimateMinListSample is the minimum measured
// listing sample before scaleDown may shrink the
// estimate (round 39 M3): 32 fast listings (one burst,
// possibly all cache-warm batch chunks) previously
// shrank the guard 10x for every call type.
const deleteEstimateMinListSample = 256

func ceilDiv(n, d int) int {
	if n <= 0 {
		return 0
	}
	return (n + d - 1) / d
}

// chunkFallbackCalls prices one account pass over folders
// in OR-parents chunks at cannot-see density d (round 39
// M2, spread bound round 40 low): a chunk containing at
// least one cannot-see folder is refused whole and falls
// back to per-folder listings, a clean chunk costs one
// batch call. d=1 is the old worst case (every folder
// per-folder), d=0 is pure batch.
//
// Round 40 low: the independence model
// (1-(1-d)^chunk chunks fall back) assumed cannot-see
// folders scatter randomly; at d=1/chunk maximal spread
// (one per chunk) makes EVERY chunk fall back while
// independence priced only ~64% of them -- a 1.53x
// underprice of the chunk component -- and clustering
// overpriced it the other way. Density alone cannot
// distinguish the two, so price the spread bound:
// fallback chunks = min(chunks, ceil(d*folders)), each
// paying its folders per-folder instead of one batch
// call. Sparse densities price the same as before
// (d=0.001 over 7000 folders: 448 vs 446 calls); the
// bound only bites where independence was optimistic.
func chunkFallbackCalls(folders, chunk int, density float64) int {
	if folders <= 0 {
		return 0
	}
	chunks := ceilDiv(folders, chunk)
	if density <= 0 {
		return chunks
	}
	if density >= 1 {
		return folders
	}
	marked := int(math.Ceil(density * float64(folders)))
	fallbackChunks := marked
	if fallbackChunks > chunks {
		fallbackChunks = chunks
	}
	// Each fallback chunk replaces 1 batch call with its
	// folder count; average chunk size keeps the last
	// short chunk honest.
	extra := int(math.Round(float64(fallbackChunks) *
		float64(folders-chunks) / float64(chunks)))
	return chunks + extra
}

// unprobedEquivalent converts one account's sampled
// cannot-see density into the density-1-equivalent
// account count the estimator prices (round 42 M1):
// the fraction of the way from batch pricing
// (density 0) to per-folder pricing (density 1) that
// chunkFallbackCalls at the sampled density sits.
// Pricing crossUnprobed/verifyUnprobed at the sum of
// equivalents reproduces the sampled crossFirst /
// verifyFirst call count (the remainder prices at the
// measured global density, ~0 in the false-413 shape);
// the aged re-probe prices separately at the summed
// sampled densities (deletePhaseEstimateSampled), not
// at this saturated equivalent. Density 1 maps to 1
// and density 0 to 0, so an unsampled account (the
// caller passes the full count) is unchanged.
func unprobedEquivalent(sampledDensity float64, folders, chunk int) float64 {
	if sampledDensity <= 0 || folders <= 0 {
		return 0
	}
	if sampledDensity >= 1 {
		return 1
	}
	batch := chunkFallbackCalls(folders, chunk, 0)
	full := chunkFallbackCalls(folders, chunk, 1)
	if full <= batch {
		return sampledDensity
	}
	eq := float64(chunkFallbackCalls(folders, chunk, sampledDensity)-batch) /
		float64(full-batch)
	if eq < 0 {
		return 0
	}
	if eq > 1 {
		return 1
	}
	return eq
}

// deleteUnprobedSampleFolders caps the per-account
// sample probe (round 42 M1): 512 folders spread
// evenly over the enumeration order, listed in batch
// chunks -- ~21 calls per account when seeable, at
// most 512 per-folder fallbacks when not. A var so
// tests can shrink it.
var deleteUnprobedSampleFolders = 512

// sampleFolderIDs picks up to n folder ids spread
// evenly over ids (enumeration/BFS order, so a
// non-shared subtree occupying a contiguous segment
// is hit in proportion to its size).
func sampleFolderIDs(ids []string, n int) []string {
	if n <= 0 || len(ids) <= n {
		return ids
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, ids[i*len(ids)/n])
	}
	return out
}

// errSampleListingProven stops a sample listing after
// its first page: acceptance of the query is the whole
// verdict, paging every child of a sampled folder
// would make the "cheap" probe pay full listings.
var errSampleListingProven = errors.New("sample listing accepted")

// probeUnprobedSample measures each listed account's
// cannot-see density over a spread sample of folders
// (round 42 M1), so the first estimate gate can tell
// "unprobed but seeable" (batch-cheap, must not
// false-413 forever) from "unprobed and invisible"
// (per-folder, refuse before burning the cross-check).
// Batch chunks first; a refused chunk falls back
// per-folder for that chunk only, exactly like the
// cross-check, and every verdict lands in the shared
// cache (probed/marked), so the real passes reuse it.
// Returns one smoothed density per service, in order:
// (marked+1)/(sampled+2), the cache density smoothing,
// so a clean 512-sample still prices a small nonzero
// density. A non-cannot-see error (auth/transient/
// quota) aborts with that account's stamp -- the
// caller answers transient, never a permanent 413 on
// a failed probe.
func probeUnprobedSample(ctx context.Context, cache *cannotSeeCache, svcs []enumService, folderIDs []string) ([]float64, error) {
	sample := sampleFolderIDs(folderIDs, deleteUnprobedSampleFolders)
	densities := make([]float64, len(svcs))
	if len(sample) == 0 {
		for i := range densities {
			densities[i] = 1
		}
		return densities, nil
	}
	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	workers := deleteParallelism
	if workers > len(svcs) {
		workers = len(svcs)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(nextIdx.Add(1) - 1)
				if i >= len(svcs) {
					return
				}
				es := svcs[i]
				marked, sampled := 0, 0
				var perr error
				for start := 0; start < len(sample) && perr == nil; start += crossCheckChunkFolders {
					end := start + crossCheckChunkFolders
					if end > len(sample) {
						end = len(sample)
					}
					chunk := cache.filter(es.svc, sample[start:end])
					if len(chunk) == 0 {
						// Every sampled folder already
						// proven cannot-see for this
						// account.
						marked += end - start
						sampled += end - start
						continue
					}
					// Folders the filter dropped are
					// proven cannot-see sample points.
					marked += (end - start) - len(chunk)
					sampled += (end - start) - len(chunk)
					lerr := retryTransientDriveOp(ctx, func() error {
						_, err := listChildrenQueryPagesFrom(ctx, es.svc,
							parentsOrQuery(chunk),
							"nextPageToken, files(id, parents)",
							listingBudget(), "",
							func([]*gdrive.File) error { return errSampleListingProven })
						if errors.Is(err, errSampleListingProven) {
							return nil
						}
						return err
					})
					if lerr == nil {
						cache.noteBatchSuccess(es.svc, chunk)
						sampled += len(chunk)
						continue
					}
					if !isCannotSeeDriveError(lerr) {
						perr = lerr
						break
					}
					if len(chunk) == 1 {
						cache.noteCannotSee(es.svc, chunk[0])
						marked++
						sampled++
						continue
					}
					cache.noteFallback()
					var cannotSeeIDs []string
					for _, id := range chunk {
						ferr := retryTransientDriveOp(ctx, func() error {
							_, err := listChildrenPagesFrom(ctx, es.svc, id,
								listingBudget(), "",
								func([]*gdrive.File) error { return errSampleListingProven })
							if errors.Is(err, errSampleListingProven) {
								return nil
							}
							return err
						})
						if ferr == nil {
							sampled++
							continue
						}
						if !isCannotSeeDriveError(ferr) {
							perr = ferr
							break
						}
						cannotSeeIDs = append(cannotSeeIDs, id)
						marked++
						sampled++
					}
					cache.noteFallbackResult(es.svc, chunk, cannotSeeIDs)
				}
				if perr != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = &enumError{stamp: es.stamp, err: perr}
					}
					mu.Unlock()
					continue
				}
				densities[i] = float64(marked+1) / float64(sampled+2)
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return densities, nil
}

// reprobeSubBatchSize is the folder sub-batch size while
// final-cross-check re-probe is active (round 39 M5):
// sized so the fresh batch jobs fit one worker wave
// (accounts x chunks <= deleteParallelism). Round 40 M4
// aged ids are individual parallel jobs on top of that,
// so the honest sharing-change window is
// cannotSeeFinalTTL (verdict age at filter) + final
// wall (waves of one-call jobs: fresh batches plus aged
// re-probes, ~5s worst case at density 1 / 12 accounts /
// 250ms) + one shrunk sub-batch delete -- documented at
// the folder loop -- instead of the old ~114s at 128
// folders / 12 accounts.
func reprobeSubBatchSize(accounts int) int {
	if accounts < 1 {
		accounts = 1
	}
	chunks := deleteParallelism / accounts
	if chunks < 1 {
		chunks = 1
	}
	size := chunks * crossCheckChunkFolders
	if size > deleteSubBatchSize {
		size = deleteSubBatchSize
	}
	if size < 1 {
		size = 1
	}
	return size
}

// shrinkBatchForAged shrinks a folder sub-batch while
// final-cross-check re-probe is active (round 39 M5,
// re-checked round 41 M3): batchSize is the current
// size, ids the folders about to be final-checked.
func shrinkBatchForAged(cache *cannotSeeCache, ids []string, batchSize, accounts int) int {
	if batchSize <= 1 || !cache.hasAgedVerdict(ids) {
		return batchSize
	}
	if shrunk := reprobeSubBatchSize(accounts); batchSize > shrunk {
		return shrunk
	}
	return batchSize
}

func deletePhaseEstimateFor(files, folders, accounts, union int) deletePhaseEstimate {
	return deletePhaseEstimateForDepth(files, folders, accounts, union, 0)
}

func deletePhaseEstimateForDepth(files, folders, accounts, union, depth int) deletePhaseEstimate {
	// No measured density: worst case, as before.
	return deletePhaseEstimateForDensity(files, folders, accounts, union, depth, 1, 0)
}

// deletePhaseEstimateForDensity is the estimator with a
// measured cannot-see density (0..1, from
// cannotSeeCache.density) and the age cannot-see
// verdicts already carry when the estimate is made
// (enumeration elapsed, round 39 M1: re-probe pricing
// previously started the verdict clock at the folder
// phase, so a tree whose verify+cross-check alone aged
// verdicts past cannotSeeFinalTTL priced re-probe at
// zero while actually paying it for every folder).
func deletePhaseEstimateForDensity(files, folders, accounts, union, depth int, density float64, verdictAgeSeed time.Duration) deletePhaseEstimate {
	return deletePhaseEstimateForDensityCross(files, folders, accounts, union, depth, density, 0, 0, verdictAgeSeed)
}

// deletePhaseEstimateForDensityCross is the estimator
// with two round-40 inputs the plain density cannot
// express:
//
//   - crossUnprobed (M1): non-union accounts enumeration
//     never probed on subfolders (only the top folder,
//     through the top-level union). The measured density
//     comes from top+owner probes only, so pricing those
//     accounts' first cross-check at it was a biased
//     sample: uneven sharing (subfolders shared with
//     top+owner, invisible to the other 10 accounts)
//     priced crossFirst at ~2,450 calls for a 5,000-folder
//     tree whose actual cross-check was ~50,410, and the
//     refusal only landed at the second gate after the
//     cross-check had burned the budget -- identically on
//     every retry. Unprobed accounts are priced at
//     density 1 for crossFirst (and for the final aged
//     re-probe, whose verdicts crossFirst will mint), so
//     the first gate can refuse before anything burns.
//     Accounts enumeration DID probe keep the measured
//     density; after the first cross-check every account
//     is probed and the second estimate passes 0 here.
//     Round 42 M1: that worst-case price also false-
//     413'd PERMANENTLY a 10,000-folder / 12-account /
//     union-2 tree every account could see (crossFirst
//   - aged re-probe at density 1 for 10 accounts
//     alone priced past the 28-minute budget, and every
//     retry re-priced the same unprobed worst case
//     without ever probing). crossUnprobed is therefore
//     a density-1-equivalent count: when the first gate
//     would refuse on unprobed pricing, the handler
//     first sample-probes each unprobed account on a
//     spread of folders (probeUnprobedSample) and
//     re-prices at the sampled equivalent. A truly
//     invisible tree samples at density ~1 and still
//     refuses before burning the cross-check.
//   - proofCalls (low): unknown-owner canDelete proof
//     GETs (one per unknown-owner node, parallel,
//     non-listing), previously unpriced work between
//     verify and cross-check. The second estimate passes
//     0 (already paid); remainingWork never includes it.
func deletePhaseEstimateForDensityCross(files, folders, accounts, union, depth int, density float64, crossUnprobed float64, proofCalls int, verdictAgeSeed time.Duration) deletePhaseEstimate {
	return deletePhaseEstimateForDensityCrossVerify(files, folders, accounts, union, depth, density, crossUnprobed, proofCalls, 0, verdictAgeSeed)
}

// deletePhaseEstimateForDensityCrossVerify adds the
// round-41 M1 input: verifyUnprobed is the sum over
// union accounts of the fraction of folders enumeration
// never probed that account on. Enumeration lists a
// subfolder through top+owner only, so a union account
// that owns few folders was probed on few folders, yet
// verifyFirst lists EVERY folder through EVERY union
// account: pricing that at the global measured density
// (a top+owner biased sample, mostly seeable pairs)
// underpriced the first gate exactly like the round-40
// non-union crossFirst bias, one pass earlier. The
// unprobed fraction of each union account prices at
// density 1; the probed remainder keeps the measured
// density. After verify every union account is probed,
// so later estimates pass 0.
func deletePhaseEstimateForDensityCrossVerify(files, folders, accounts, union, depth int, density float64, crossUnprobed float64, proofCalls int, verifyUnprobed float64, verdictAgeSeed time.Duration) deletePhaseEstimate {
	return deletePhaseEstimateSampled(files, folders, accounts, union, depth, density, crossUnprobed, proofCalls, verifyUnprobed, crossUnprobed+verifyUnprobed, verdictAgeSeed)
}

// deletePhaseEstimateSampled is the estimator with a
// sample-probed unprobed price (round 42 M1):
// crossUnprobed/verifyUnprobed are chunk-fallback
// equivalents (unprobedEquivalent, saturating at 1 per
// account once every chunk would fall back), while
// reprobeUnprobed is the sum of sampled densities --
// the aged re-probe pays per marked folder, so pricing
// it at the saturated chunk equivalent would charge a
// density-0.1 account a full density-1 re-probe.
func deletePhaseEstimateSampled(files, folders, accounts, union, depth int, density float64, crossUnprobed float64, proofCalls int, verifyUnprobed, reprobeUnprobed float64, verdictAgeSeed time.Duration) deletePhaseEstimate {
	if accounts < 1 {
		accounts = 1
	}
	if union < 1 {
		union = 1
	}
	if union > accounts {
		union = accounts
	}
	if depth < 0 {
		depth = 0
	}
	if density < 0 {
		density = 0
	}
	if density > 1 {
		density = 1
	}
	if crossUnprobed < 0 {
		crossUnprobed = 0
	}
	if crossUnprobed > float64(accounts-union) {
		crossUnprobed = float64(accounts - union)
	}
	if proofCalls < 0 {
		proofCalls = 0
	}
	if verifyUnprobed < 0 {
		verifyUnprobed = 0
	}
	if verifyUnprobed > float64(union) {
		verifyUnprobed = float64(union)
	}
	pages := ceilDiv(files+folders, 1000)
	base := files*2 + folders*5
	verifyFirst := int(math.Round((float64(union)-verifyUnprobed)*
		float64(chunkFallbackCalls(folders, enumChunkFolders, density))+
		verifyUnprobed*float64(chunkFallbackCalls(folders, enumChunkFolders, 1)))) +
		union*pages
	probedNonUnion := float64(accounts-union) - crossUnprobed
	crossFirst := int(math.Round(crossUnprobed*
		float64(chunkFallbackCalls(folders, crossCheckChunkFolders, 1)+pages)+
		probedNonUnion*float64(chunkFallbackCalls(folders, crossCheckChunkFolders, density)+pages))) +
		union*(ceilDiv(folders, crossCheckChunkFolders)+pages)
	crossRepeat := accounts * (ceilDiv(folders, crossCheckChunkFolders) + pages)
	reverifyShare := base / 2
	topCross := accounts
	// Verdict age when the folder phase starts (M1):
	// seed (enumeration) + half the verify pass (verdicts
	// are marked through it) + first cross-check + file
	// deletes + pre-folder cross-check, at model latency.
	ageCalls := verifyFirst/2 + proofCalls + crossFirst + files*2 + crossRepeat
	verdictAge := verdictAgeSeed + time.Duration(ageCalls)*deleteModelCallLatency/time.Duration(deleteParallelism)
	// Final cross-check, sub-batch by sub-batch at JOB
	// granularity (round 39 M1, aged jobs round 40 M4):
	// jobs are chunk x account behind a barrier. Round 39
	// priced a fallback job listing its whole chunk
	// serially, and the runtime did exactly that: at
	// density 0.01 over 5,000 folders the final wall was
	// ~624s of a ~1,062s estimate, although the average
	// aged verdict count was 0.25 folders per
	// account-chunk. Round 40 splits aged ids into
	// individual parallel jobs (see the cross-check), so
	// every job is ONE call: fresh batch jobs
	// (accounts x chunks) plus aged re-probe jobs
	// (expected aged verdicts: probed accounts at the
	// measured density, unprobed accounts at density 1,
	// M1). Wall is waves x one latency, and the honest
	// sharing-change window is cannotSeeFinalTTL + this
	// wall + one shrunk sub-batch delete.
	// A sub-batch re-probes only when its verdicts are
	// aged at ITS start; aged batches shrink (round 39
	// M5), which is priced here too.
	finalWall := time.Duration(0)
	finalCalls := 0
	reprobeCalls := 0
	elapsedFolder := time.Duration(0)
	if reprobeUnprobed < 0 {
		reprobeUnprobed = 0
	}
	if reprobeUnprobed > float64(accounts) {
		reprobeUnprobed = float64(accounts)
	}
	reprobeDensityAccounts := (float64(accounts)-reprobeUnprobed)*density +
		reprobeUnprobed
	if reprobeDensityAccounts > float64(accounts) {
		reprobeDensityAccounts = float64(accounts)
	}
	for remaining := folders; remaining > 0; {
		aged := cannotSeeFinalTTL <= 0 || verdictAge+elapsedFolder >= cannotSeeFinalTTL
		batchSize := deleteSubBatchSize
		if aged && reprobeDensityAccounts > 0 {
			batchSize = reprobeSubBatchSize(accounts)
		}
		if batchSize < 1 {
			batchSize = 1
		}
		batch := remaining
		if batch > batchSize {
			batch = batchSize
		}
		chunks := ceilDiv(batch, crossCheckChunkFolders)
		jobs := accounts * chunks
		if aged && reprobeDensityAccounts > 0 {
			agedJobs := int(math.Round(reprobeDensityAccounts * float64(batch)))
			jobs += agedJobs
			reprobeCalls += agedJobs
		}
		waves := ceilDiv(jobs, deleteParallelism)
		wall := time.Duration(waves) * deleteModelCallLatency
		finalWall += wall
		finalCalls += jobs
		// Advance the folder-phase clock: final check +
		// this batch's deletes (parallel share; the depth
		// serial term is separate) + its reverify share.
		elapsedFolder += wall +
			time.Duration(batch*5)*deleteModelCallLatency/time.Duration(deleteParallelism) +
			time.Duration(batch*5/2)*deleteModelCallLatency/time.Duration(deleteParallelism)
		remaining -= batch
	}
	// Top final cross-check: one folder x accounts, one
	// wave at any plausible pool size.
	topWaves := ceilDiv(accounts, deleteParallelism)
	finalWall += time.Duration(topWaves) * deleteModelCallLatency
	finalCalls += accounts
	// Expiry term (round 39 M1, precision round 40 low):
	// general-pass verdicts expire at cannotSeeCacheTTL;
	// a delete projected past it re-pays the fallback
	// extra (beyond batch) when the repeating pass
	// (reverify over needed ancestors, through the union
	// accounts) re-encounters expired verdicts in each
	// further TTL window. The final re-probe is priced
	// separately above and the pre-folder cross-check
	// runs once, so this charges the needed-ancestor set,
	// not accounts x folders. Round 39 charged
	// int(est/TTL) full windows over depth x sub-batch
	// ancestors, imprecise both ways: a projection ending
	// just past a TTL boundary paid a whole extra window
	// (overprice), verdict age already carried into the
	// folder phase was ignored (underprice when the seed
	// alone crossed a boundary), depth-1 trees charged
	// 128 ancestors although needed ancestors of depth-1
	// folders are only the top (overprice), and two
	// fixed-point iterations could stop before the expiry
	// work's own lengthening converged (underprice).
	// Now: windows are the TTL boundaries the verdict age
	// crosses during the remaining work, needed ancestors
	// scale with depth-1, and iteration runs to a fixed
	// point (bounded).
	// Round 41 M2: the pre-folder passes themselves
	// (reverify-all through the union accounts, then the
	// all-account cross-check, both only when files were
	// deleted first) filter cannot-see verdicts only
	// while younger than cannotSeeCacheTTL. When the
	// projected verdict age crosses that TTL before the
	// pre-folder phase -- a long verify/cross-first/file
	// phase -- expired verdicts re-enter those batch
	// queries, chunks are refused whole, and both passes
	// re-pay per-folder fallback at the measured density
	// (density 1 for the still-unprobed fractions). The
	// old expiry term charged only needed-ancestor
	// reverify during the folder phase (and nothing at
	// depth 1), so a wide tree crossing the TTL during
	// its file phase underpriced both pre-folder passes
	// by up to accounts x folders. Folder-only trees
	// skip both passes and pay nothing here. Verdicts
	// re-proven by the pre-folder passes are fresh at
	// folder-phase start, so the folder-phase window
	// count below restarts from the cross-check's own
	// model duration instead of double-charging the
	// same expiry.
	preFolderExpiryCalls := 0
	ageBase := verdictAge
	if cannotSeeCacheTTL > 0 && folders > 0 && files > 0 && density > 0 {
		preFolderAge := verdictAgeSeed + time.Duration(
			verifyFirst/2+proofCalls+crossFirst+files*2)*
			deleteModelCallLatency/time.Duration(deleteParallelism)
		if preFolderAge >= cannotSeeCacheTTL {
			crossExtra := func(d float64) float64 {
				return float64(chunkFallbackCalls(folders, crossCheckChunkFolders, d) -
					ceilDiv(folders, crossCheckChunkFolders))
			}
			verifyExtra := func(d float64) float64 {
				return float64(chunkFallbackCalls(folders, enumChunkFolders, d) -
					ceilDiv(folders, enumChunkFolders))
			}
			expiredAtDensity := float64(accounts) - crossUnprobed - verifyUnprobed
			if expiredAtDensity < 0 {
				expiredAtDensity = 0
			}
			expiredAtOne := crossUnprobed + verifyUnprobed
			preFolderExpiryCalls = int(math.Round(
				expiredAtDensity*crossExtra(density) +
					expiredAtOne*crossExtra(1) +
					(float64(union)-verifyUnprobed)*verifyExtra(density) +
					verifyUnprobed*verifyExtra(1)))
			if preFolderExpiryCalls > 0 {
				ageBase = time.Duration(crossRepeat) *
					deleteModelCallLatency / time.Duration(deleteParallelism)
			}
		}
	}
	expiryCalls := preFolderExpiryCalls
	serial := time.Duration(depth) * deleteSerialCallsPerLevel *
		deleteModelCallLatency
	if deleteParallelism > 1 {
		serial -= serial / time.Duration(deleteParallelism)
	}
	estFor := func(expiry int) (est, listing, nonListing time.Duration, calls, repeat int) {
		repeat = crossRepeat + finalCalls + reverifyShare + topCross + expiry
		calls = base + crossFirst + verifyFirst + proofCalls + repeat
		// Base listing share: folder empty-checks (2 of
		// the 5 folder calls); the rest of base is
		// parentage GETs + deletes, which a measured
		// LISTING latency must not scale (M3).
		baseListing := folders * 2
		listingCalls := verifyFirst + crossFirst + crossRepeat +
			reverifyShare + topCross + expiry + baseListing
		listing = time.Duration(listingCalls)*deleteModelCallLatency/time.Duration(deleteParallelism) + finalWall
		nonListing = time.Duration(base-baseListing+proofCalls) * deleteModelCallLatency / time.Duration(deleteParallelism)
		est = listing + nonListing + serial
		return est, listing, nonListing, calls, repeat
	}
	est, listingEst, nonListingEst, calls, repeat := estFor(expiryCalls)
	if cannotSeeCacheTTL > 0 && folders > 0 && density > 0 && depth > 1 {
		needed := (depth - 1) * deleteSubBatchSize
		if needed > folders {
			needed = folders
		}
		extra := chunkFallbackCalls(needed, crossCheckChunkFolders, density) -
			ceilDiv(needed, crossCheckChunkFolders)
		if extra > 0 {
			for i := 0; i < 8; i++ {
				// Remaining work after the pre-checks, at
				// the current expiry price: the span over
				// which verdicts keep ageing past TTL
				// boundaries and reverify re-pays.
				remainingEst := time.Duration(crossRepeat+reverifyShare+topCross+expiryCalls+folders*2)*
					deleteModelCallLatency/time.Duration(deleteParallelism) + finalWall +
					time.Duration(base-folders*2)*deleteModelCallLatency/time.Duration(deleteParallelism) +
					serial
				windows := int((ageBase+remainingEst)/cannotSeeCacheTTL) -
					int(ageBase/cannotSeeCacheTTL)
				// Verdicts already past TTL at folder-phase
				// start re-pay on the first folder-phase
				// reverify even if no further boundary is
				// crossed inside the remaining span.
				if ageBase >= cannotSeeCacheTTL && windows < 1 {
					windows = 1
				}
				if windows <= 0 {
					break
				}
				next := preFolderExpiryCalls + windows*union*extra
				if next == expiryCalls {
					break
				}
				expiryCalls = next
				est, listingEst, nonListingEst, calls, repeat = estFor(expiryCalls)
			}
		}
	}
	d := 2*est + deletePhaseEstimateSlack
	if d < folderDeleteTimeout {
		d = folderDeleteTimeout
	}
	if d > 25*time.Minute {
		d = 25 * time.Minute
	}
	remaining := base + repeat
	remainingListing := time.Duration(crossRepeat+reverifyShare+topCross+expiryCalls+folders*2)*
		deleteModelCallLatency/time.Duration(deleteParallelism) + finalWall
	remainingNonList := time.Duration(base-folders*2) * deleteModelCallLatency / time.Duration(deleteParallelism)
	return deletePhaseEstimate{
		calls:                calls,
		baseCalls:            base,
		crossFirst:           crossFirst,
		verifyFirst:          verifyFirst,
		repeatCalls:          repeat,
		depth:                depth,
		serialEst:            serial,
		est:                  est,
		deadline:             d,
		remainingCalls:       remaining,
		remainingEst:         remainingListing + remainingNonList + serial,
		listingEst:           listingEst,
		nonListingEst:        nonListingEst,
		remainingListing:     remainingListing,
		remainingNonList:     remainingNonList,
		finalCrossEst:        finalWall,
		finalCrossCalls:      finalCalls,
		reprobeCalls:         reprobeCalls,
		expiryCalls:          expiryCalls,
		density:              density,
		verdictAgeAtFolder:   verdictAge,
		crossUnprobed:        crossUnprobed,
		proofCalls:           proofCalls,
		verifyUnprobed:       verifyUnprobed,
		preFolderExpiryCalls: preFolderExpiryCalls,
	}
}

// actualVerdictAgeSeed converts ACTUAL elapsed time
// since enumeration start into the estimator's seed
// (round 41 low): the estimator adds model time for
// the pre-folder passes to the seed, so seeding a
// later estimate with enumElapsed alone assumed those
// passes took exactly model time -- a verify/cross-
// check that actually ran slower aged verdicts past
// the re-probe/expiry pricing, and a faster one
// overpriced it. Subtracting the model time of the
// passes already paid leaves a seed whose projected
// verdict age is actual-elapsed + model-remaining,
// neither double-counting (round 40 M3) nor assuming
// the model was the reality.
func actualVerdictAgeSeed(sinceEnumStart time.Duration, modelPaidCalls int) time.Duration {
	seed := sinceEnumStart - time.Duration(modelPaidCalls)*
		deleteModelCallLatency/time.Duration(deleteParallelism)
	if seed < 0 {
		return 0
	}
	return seed
}

// scaleDown adjusts the LISTING component of the
// projection by a measured per-listing-call latency
// below the model (round 38 false-413 model, bounded
// round 39 M3): only listing calls scale (a fast listing
// burst says nothing about delete/parentage latency or
// the depth serial term), the ratio is floored at 0.25
// (at most a 4x shrink, not 10x), and the caller must
// have a real sample (deleteEstimateMinListSample).
// Never scales up: a slow Drive proceeds under the
// overall cap and expiry classifies honestly instead of
// refusing up front on a noisy measurement.
func (e *deletePhaseEstimate) scaleDown(measured time.Duration) {
	if measured <= 0 || measured >= deleteModelCallLatency {
		return
	}
	ratio := float64(measured) / float64(deleteModelCallLatency)
	if ratio < 0.25 {
		ratio = 0.25
	}
	e.listingEst = time.Duration(float64(e.listingEst) * ratio)
	e.finalCrossEst = time.Duration(float64(e.finalCrossEst) * ratio)
	e.remainingListing = time.Duration(float64(e.remainingListing) * ratio)
	e.est = e.nonListingEst + e.listingEst + e.serialEst
	e.remainingEst = e.remainingNonList + e.remainingListing + e.serialEst
}

// remainingWork is the projected duration of the work
// left after the pre-checks (deletes + repeats + depth
// serial term), without the 2x safety factor: if even
// this exceeds the remaining overall budget, the tree
// is too large for one delete and an identical retry
// would fail identically.
func (e deletePhaseEstimate) remainingWork() time.Duration {
	return e.remainingEst
}

// tooDeep reports whether depth dominates the estimate,
// for an honest 413 message (round 38 M4, threshold
// round 39 M6): serial dominance is the criterion, not
// an arbitrary depth>=256 -- a depth-255 tree at high
// latency expired as a transient 502 on every retry
// because 255 missed the old threshold by one.
func (e deletePhaseEstimate) tooDeep() bool {
	return e.depth >= 32 && e.serialEst >= 2*time.Minute && e.serialEst > e.est/2
}

// deletePhaseDeadline keeps the round-35/36 signature for
// callers without a union size (union assumed ~2, the
// top+owner pair); the delete path itself uses
// deletePhaseEstimateFor with the real union.
func deletePhaseDeadline(files, folders, accounts int) time.Duration {
	union := accounts
	if union > 2 {
		union = 2
	}
	return deletePhaseEstimateFor(files, folders, accounts, union).deadline
}

// cannotSeeCache remembers, for ONE folder-delete
// operation, which folders each account definitively
// cannot see, and when that verdict was proven (round
// 37 H1, TTL round 38 M3). Without it every repeat pass
// re-paid the per-folder fallback for the same
// cannot-see parents. With it, repeat passes filter
// known cannot-see folders out of each account's batch
// query, so the batch succeeds for the folders that
// account CAN see.
//
// Round 38 M3: the verdict is NOT monotone. Sharing can
// change mid-delete: a folder shared with account X
// after X proved cannot-see, plus a child added that
// only X can see, was filtered out of X's final
// cross-check forever and orphaned under a success
// claim. Verdicts therefore carry timestamps: general
// passes filter only verdicts younger than
// cannotSeeCacheTTL, and the FINAL cross-check before a
// folder sub-batch (filterFinal) only verdicts younger
// than cannotSeeFinalTTL -- an older verdict is
// re-probed per-folder, so a sharing change is seen
// before those folders delete. fallback records
// whether any per-folder fallback actually triggered,
// for the too-large verdict.
type cannotSeeCache struct {
	mu       sync.Mutex
	bySvc    map[*gdrive.Service]map[string]time.Time
	fallback bool
	// probed tracks distinct (account, folder) pairs a
	// listing has actually judged (round 39 M2), so the
	// fallback density is marked/probed over distinct
	// pairs -- repeat passes over filtered chunks must
	// not dilute it toward zero.
	probed map[*gdrive.Service]map[string]struct{}
}

func newCannotSeeCache() *cannotSeeCache {
	return &cannotSeeCache{bySvc: map[*gdrive.Service]map[string]time.Time{}}
}

func (c *cannotSeeCache) mark(svc *gdrive.Service, ids ...string) {
	if c == nil || svc == nil || len(ids) == 0 {
		return
	}
	now := time.Now()
	c.mu.Lock()
	set := c.bySvc[svc]
	if set == nil {
		set = map[string]time.Time{}
		c.bySvc[svc] = set
	}
	for _, id := range ids {
		set[id] = now
	}
	c.mu.Unlock()
}

// unmark drops cannot-see verdicts a re-probe just
// disproved (round 39 M1): a batch/fallback listing that
// now succeeds for a folder proves the account can see
// it, so later passes must not keep filtering it out
// (or re-probing it) on the stale verdict.
func (c *cannotSeeCache) unmark(svc *gdrive.Service, ids ...string) {
	if c == nil || svc == nil || len(ids) == 0 {
		return
	}
	c.mu.Lock()
	if set := c.bySvc[svc]; set != nil {
		for _, id := range ids {
			delete(set, id)
		}
	}
	c.mu.Unlock()
}

func (c *cannotSeeCache) noteProbedLocked(svc *gdrive.Service, ids []string) {
	if c.probed == nil {
		c.probed = map[*gdrive.Service]map[string]struct{}{}
	}
	set := c.probed[svc]
	if set == nil {
		set = map[string]struct{}{}
		c.probed[svc] = set
	}
	for _, id := range ids {
		set[id] = struct{}{}
	}
}

// noteBatchSuccess records a batch listing that succeeded
// naming ids: every named folder was judged seeable by
// this account (unmarking any stale verdict, M1) and
// counts toward the density denominator (M2).
func (c *cannotSeeCache) noteBatchSuccess(svc *gdrive.Service, ids []string) {
	if c == nil || svc == nil || len(ids) == 0 {
		return
	}
	c.mu.Lock()
	c.noteProbedLocked(svc, ids)
	if set := c.bySvc[svc]; set != nil {
		for _, id := range ids {
			delete(set, id)
		}
	}
	c.mu.Unlock()
}

// noteCannotSee records a definitive single-folder
// cannot-see verdict.
func (c *cannotSeeCache) noteCannotSee(svc *gdrive.Service, id string) {
	if c == nil || svc == nil || id == "" {
		return
	}
	c.mu.Lock()
	c.noteProbedLocked(svc, []string{id})
	set := c.bySvc[svc]
	if set == nil {
		set = map[string]time.Time{}
		c.bySvc[svc] = set
	}
	set[id] = time.Now()
	c.mu.Unlock()
}

// noteFallbackResult records a per-folder fallback over
// ids where cannotSeeIDs proved cannot-see and the rest
// proved seeable (unmarked, M1).
func (c *cannotSeeCache) noteFallbackResult(svc *gdrive.Service, ids, cannotSeeIDs []string) {
	if c == nil || svc == nil || len(ids) == 0 {
		return
	}
	cs := make(map[string]bool, len(cannotSeeIDs))
	for _, id := range cannotSeeIDs {
		cs[id] = true
	}
	now := time.Now()
	c.mu.Lock()
	c.noteProbedLocked(svc, ids)
	set := c.bySvc[svc]
	if set == nil {
		set = map[string]time.Time{}
		c.bySvc[svc] = set
	}
	for _, id := range ids {
		if cs[id] {
			set[id] = now
		} else {
			delete(set, id)
		}
	}
	c.mu.Unlock()
}

// density is the measured cannot-see density over
// distinct probed (account, folder) pairs, smoothed so
// a tiny sample stays conservative (round 39 M2): one
// cannot-see in a 20-folder chunk prices near worst
// case, one in ten thousand probed pairs prices sparse.
// ok=false when nothing was probed yet.
func (c *cannotSeeCache) density() (float64, bool) {
	if c == nil {
		return 1, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	probed, marked := 0, 0
	for _, set := range c.probed {
		probed += len(set)
	}
	for _, set := range c.bySvc {
		marked += len(set)
	}
	if probed == 0 {
		return 1, false
	}
	if marked > probed {
		marked = probed
	}
	return float64(marked+1) / float64(probed+2), true
}

// hasAgedVerdict reports whether any account holds a
// cannot-see verdict for ids aged past the final TTL
// (round 39 M5: the folder loop shrinks the sub-batch
// while re-probe is active).
// probedCount is how many distinct folders one account
// has actually been judged on (round 40 M1): the first
// estimate compares it against the folder count to tell
// accounts enumeration probed on subfolders from
// non-union accounts that only ever listed the top
// folder, whose cross-check must be priced at density 1
// instead of the biased top+owner sample.
func (c *cannotSeeCache) probedCount(svc *gdrive.Service) int {
	if c == nil || svc == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.probed[svc])
}

// splitAgedFinal partitions ids for the FINAL cross-check
// (round 40 M4): fresh ids (seeable, unknown, or a
// cannot-see verdict still inside cannotSeeFinalTTL,
// which filters out) stay in the batch query, while aged
// cannot-see ids come back separately so the caller can
// re-probe each as its own parallel job. Previously the
// aged ids rode inside the batch chunk, the batch was
// refused whole, and the per-folder fallback listed the
// entire 25-folder chunk serially inside one job --
// final-cross-check wall dominated by serial fallback
// even when only a fraction of a folder per chunk was
// actually aged. Fail-closed is unchanged: every aged id
// is still listed through this account before its folder
// deletes, just in parallel instead of serially.
func (c *cannotSeeCache) splitAgedFinal(svc *gdrive.Service, ids []string) (fresh, aged []string) {
	if c == nil || svc == nil {
		return ids, nil
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	set := c.bySvc[svc]
	if len(set) == 0 {
		return ids, nil
	}
	for _, id := range ids {
		proven, ok := set[id]
		if !ok {
			fresh = append(fresh, id)
			continue
		}
		if cannotSeeFinalTTL <= 0 || now.Sub(proven) >= cannotSeeFinalTTL {
			aged = append(aged, id)
		}
		// Fresh cannot-see verdict: filtered out of both,
		// exactly as filterFinal dropped it.
	}
	if aged == nil {
		// Nothing aged: hand back the original slice so
		// the common path allocates nothing. (fresh may
		// still have dropped fresh verdicts above; only
		// reuse ids when nothing dropped either.)
		if len(fresh) == len(ids) {
			return ids, nil
		}
		return fresh, nil
	}
	return fresh, aged
}

func (c *cannotSeeCache) hasAgedVerdict(ids []string) bool {
	if c == nil || len(ids) == 0 {
		return false
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, set := range c.bySvc {
		for _, id := range ids {
			if proven, ok := set[id]; ok &&
				(cannotSeeFinalTTL <= 0 || now.Sub(proven) >= cannotSeeFinalTTL) {
				return true
			}
		}
	}
	return false
}

func (c *cannotSeeCache) noteFallback() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.fallback = true
	c.mu.Unlock()
}

func (c *cannotSeeCache) fallbackTriggered() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fallback
}

// filter drops ids this service proved it cannot see
// within cannotSeeCacheTTL. Returns ids unchanged (no
// allocation) when nothing is known for the service.
func (c *cannotSeeCache) filter(svc *gdrive.Service, ids []string) []string {
	return c.filterAge(svc, ids, cannotSeeCacheTTL)
}

// filterFinal is filter for the last cross-check before
// a folder sub-batch deletes (round 38 M3): only
// verdicts younger than cannotSeeFinalTTL filter;
// older verdicts are re-probed so a mid-delete sharing
// change cannot hide a child from the one account that
// can now see it.
func (c *cannotSeeCache) filterFinal(svc *gdrive.Service, ids []string) []string {
	return c.filterAge(svc, ids, cannotSeeFinalTTL)
}

func (c *cannotSeeCache) filterAge(svc *gdrive.Service, ids []string, maxAge time.Duration) []string {
	if c == nil || svc == nil {
		return ids
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	set := c.bySvc[svc]
	if len(set) == 0 {
		return ids
	}
	// Round 38 low: no allocation when nothing drops
	// (the common repeat-pass case for accounts that
	// can see the whole chunk).
	drops := false
	for _, id := range ids {
		if proven, ok := set[id]; ok && now.Sub(proven) < maxAge {
			drops = true
			break
		}
	}
	if !drops {
		return ids
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if proven, ok := set[id]; ok && now.Sub(proven) < maxAge {
			continue
		}
		out = append(out, id)
	}
	return out
}

// neededAncestorFolders returns the remaining folders whose
// chain to the top actually gates a remaining item: strict
// enumerated ancestors of remaining files/folders, closed
// upward. A remaining folder's own move-out is caught by its
// per-node parentage check before deletion; what the chain
// reverify must catch is an ANCESTOR leaving with the whole
// subtree. A wide tree (5000 depth-1 folders) therefore
// re-verifies ~nothing per round instead of 5000 GETs, and a
// file phase only re-verifies folders still holding files.
func neededAncestorFolders(topID string, remainingFiles, remainingFolders []deleteNode, folderByID map[string]deleteNode) []deleteNode {
	needed := map[string]bool{}
	var mark func(parent string)
	mark = func(parent string) {
		if parent == "" || parent == topID || needed[parent] {
			return
		}
		node, ok := folderByID[parent]
		if !ok {
			return
		}
		needed[parent] = true
		// Every parent link gates the chain (round 42
		// M2): a multi-parent ancestor stays in-tree
		// through any one of them, so verify them all
		// instead of only the first-seen chain.
		for _, up := range node.allParents() {
			mark(up)
		}
	}
	for _, n := range remainingFiles {
		for _, parent := range n.allParents() {
			mark(parent)
		}
	}
	for _, n := range remainingFolders {
		for _, parent := range n.allParents() {
			mark(parent)
		}
	}
	out := make([]deleteNode, 0, len(needed))
	for _, n := range remainingFolders {
		if needed[n.id] {
			out = append(out, n)
		}
	}
	return out
}

// mutationGate makes a mutation's delete-registry check + Drive
// mutation atomic against a folder-delete claim registering
// (round 13 M1). Mutations (rename/move, create-folder, restore,
// single-file delete, upload destination registration) hold the
// READ side across check+mutation; a delete claim takes the
// WRITE side only long enough to register itself (and snapshot
// in-flight upload destinations). So a claim either registered
// before the mutation's check (the mutation 409s) or waits for
// the mutation to land, after which enumeration sees the
// created/moved/restored item. The write side is never held
// across a Drive call, and the read side is held only across
// the final check+mutation (bounded by driveCallTimeout /
// folderCreateCallTimeout), never across staging or a whole
// upload leg — uploads use the destination registry below for
// the leg itself. Go's RWMutex blocks new readers while a
// writer waits, so a claim cannot starve behind a stream of
// mutations. Lock order: mutationGate -> deleteInProgress /
// uploadDestRegistry mutexes; nothing takes those and then the
// gate, and no gate holder calls a claim function (the folder
// delete path never holds the read side).
var mutationGate sync.RWMutex

// deleteInProgress registry (round 11 M1, hardened round 12
// H1/M1, round 13 M1): folder ids whose tree is being
// permanently deleted, each claimed by exactly one delete
// operation (owner token). Mutations check it against the
// item/destination ANCESTOR CHAIN (folderDeleteBlocks), not
// just exact ids: a file descendant of a deleting tree must
// not be moved out and then deleted from its new home, and an
// upload/create/move into a subfolder must not slip in while
// enumeration is still running. The top folder is claimed
// before enumeration; descendant folders are claimed as
// enumeration discovers them, with acquire semantics — an
// overlapping delete of a subtree fails the claim and the
// whole operation aborts before deleting anything (no double
// delete / double counting). A claim also conflicts with an
// in-flight upload into that folder (uploadDestRegistry), so
// the delete aborts honestly (409) instead of deleting a
// folder under a landing upload. External Drive-UI changes
// cannot be locked out — the per-node parentage
// re-verification and empty-check before each delete are the
// backstop.
var deleteInProgress = struct {
	sync.Mutex
	ids   map[string]uint64
	token uint64
}{ids: map[string]uint64{}}

// deleteClaimCount / deleteRegistryGen mirror the registry for
// lock-free fast paths: folderDeleteBlocks with no delete
// running (the overwhelmingly common case, on every mutation)
// is one atomic load, and the generation lets a mutation prove
// the registry did not change between its outside-gate check
// and taking the gate read side (see CreateFolder).
var (
	deleteClaimCount  atomic.Int64
	deleteRegistryGen atomic.Uint64
)

func deleteRegistryGeneration() uint64 { return deleteRegistryGen.Load() }

func folderDeleteInProgress(id string) bool {
	if id == "" || deleteClaimCount.Load() == 0 {
		return false
	}
	deleteInProgress.Lock()
	defer deleteInProgress.Unlock()
	_, ok := deleteInProgress.ids[id]
	return ok
}

// folderDeleteBlocks reports whether any of ids is, or sits
// below, a folder tree being permanently deleted (ancestor-chain
// check, round 12 H1). Fast path: no delete running, one atomic
// load and no Drive calls. Round 14 M2: the walk tests each
// ancestor against the registry via predicate (O(depth) map
// lookups) instead of snapshotting every claimed folder id and
// building a set per check — a 10k-folder delete made every
// concurrent mutation copy ~10k ids. An error means the chain
// could not be proven — callers fail closed (503) rather than
// mutate into a dying tree.
// mutationGateWalkTimeout bounds one delete-registry
// ancestor walk (round 35 low): the in-gate fallback walk
// in lockMutationGateChecked previously had no explicit
// deadline of its own (request ctx + the 30s ancestry
// timeout per id, stacked), stalling claim writers behind
// the gate read side. Exceeding it is an error: callers
// fail closed with 503. A var so tests can shrink it.
var mutationGateWalkTimeout = 10 * time.Second

// inGateWalkCtx bounds an ancestry re-verdict run while
// holding mutationGate's read side (round 36 low): the
// registry walk (folderDeleteBlocks) already had
// mutationGateWalkTimeout, but the in-gate fresh
// re-verdicts in delete/restore/rename/create-folder
// ran on the bare request ctx, so a slow ancestry walk
// could stall claim writers (and, via RWMutex writer
// preference, every later mutation) far past the walk
// budget. One shared deadline covers the whole
// re-verdict; expiry reads as Uncertain and callers
// fail closed 503.
func inGateWalkCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, mutationGateWalkTimeout)
}

func folderDeleteBlocks(ctx context.Context, pool *drive.Pool, svc *gdrive.Service, stamp drive.HealthStamp, ids ...string) (bool, error) {
	if deleteClaimCount.Load() == 0 {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, mutationGateWalkTimeout)
	defer cancel()
	for _, id := range ids {
		if id != "" && folderDeleteInProgress(id) {
			return true, nil
		}
	}
	for _, id := range ids {
		if id == "" {
			continue
		}
		blocked, err := pool.IsDescendantOfFreshFunc(ctx, svc, id, stamp, folderDeleteInProgress)
		if err != nil {
			return false, err
		}
		if blocked {
			return true, nil
		}
	}
	return false, nil
}

// lockMutationGateChecked proves ids are not delete-blocked and
// returns holding mutationGate's read side, so the caller's
// check+mutation is atomic against a delete claim registering
// (round 13 M1). Round 14 M1: the recheck after a generation
// change runs OUTSIDE the gate (optimistic loop) — previously a
// fresh ancestor walk ran while holding the read side, stalling
// the claim writer (and, via Go RWMutex writer preference, every
// later mutation) for the whole walk whenever claims were
// churning during enumeration. The loop only repeats while the
// registry actually changes during the check; the gate is held
// only across the caller's bounded mutation. Release via the
// returned func (defer it: panic-safe, round 14 low).
// mutationGateMaxOptimisticRetries bounds the optimistic
// check-then-lock loop below (round 33 M1). Enumeration claims
// bump the registry generation per page batch, so under a
// large tree delete a mutation could previously loop
// unboundedly, re-running a fresh ancestor walk (Drive calls)
// per generation change — starvation for the mutation and
// call amplification against Google. After this many retries
// the check re-runs once INSIDE the gate: a claim writer
// stalls for that one bounded walk, but the mutation is
// guaranteed to terminate. A var so tests can shrink it.
var mutationGateMaxOptimisticRetries = 2

// deleteVerdictFreshWindow is how long a fresh ancestry
// verdict stays trustworthy across gate acquisition
// (round 34 low): younger than this, the in-gate re-walk is
// skipped; older (queued behind claims), it re-runs.
var deleteVerdictFreshWindow = 2 * time.Second

// acquireMutationGateRead takes mutationGate's read side,
// honouring ctx while queued behind a claim writer (a plain
// RLock could pin a disconnected client's handler until every
// current reader's bounded mutation finished). The abandoned
// goroutine releases the lock as soon as it eventually
// acquires it, so nothing leaks past the writer.
func acquireMutationGateRead(ctx context.Context) (func(), error) {
	if mutationGate.TryRLock() {
		return mutationGate.RUnlock, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	acquired := make(chan struct{})
	abandoned := make(chan struct{})
	go func() {
		mutationGate.RLock()
		select {
		case acquired <- struct{}{}:
		case <-abandoned:
			mutationGate.RUnlock()
		}
	}()
	select {
	case <-acquired:
		return mutationGate.RUnlock, nil
	case <-ctx.Done():
		close(abandoned)
		return nil, ctx.Err()
	}
}

// acquireMutationGateWrite takes mutationGate's write
// side honouring ctx while queued behind mutation
// readers (round 37 M1): a delete claim previously
// queued on a bare Lock() outside every deadline, so a
// stream of bounded mutations could pin the claim --
// and the handler -- past the overall cap. Same
// abandoned-goroutine pattern as the read side: if ctx
// dies first, the goroutine releases the lock as soon
// as it eventually acquires it, so nothing leaks and
// no claim is registered for a dead operation (the
// caller registers only after a successful acquire).
func acquireMutationGateWrite(ctx context.Context) (func(), error) {
	if mutationGate.TryLock() {
		return mutationGate.Unlock, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	acquired := make(chan struct{})
	abandoned := make(chan struct{})
	go func() {
		mutationGate.Lock()
		select {
		case acquired <- struct{}{}:
		case <-abandoned:
			mutationGate.Unlock()
		}
	}()
	select {
	case <-acquired:
		return mutationGate.Unlock, nil
	case <-ctx.Done():
		close(abandoned)
		return nil, ctx.Err()
	}
}

func lockMutationGateChecked(ctx context.Context, pool *drive.Pool, svc *gdrive.Service, stamp drive.HealthStamp, ids ...string) (release func(), blocked bool, err error) {
	for attempt := 0; ; attempt++ {
		gen := deleteRegistryGeneration()
		blocked, err = folderDeleteBlocks(ctx, pool, svc, stamp, ids...)
		if err != nil || blocked {
			return nil, blocked, err
		}
		release, err = acquireMutationGateRead(ctx)
		if err != nil {
			return nil, false, err
		}
		if deleteRegistryGeneration() == gen {
			return release, false, nil
		}
		if attempt >= mutationGateMaxOptimisticRetries {
			// Bounded fallback (round 33 M1): prove the
			// check inside the gate instead of looping
			// against claim churn forever.
			blocked, err = folderDeleteBlocks(ctx, pool, svc, stamp, ids...)
			if err != nil || blocked {
				release()
				return nil, blocked, err
			}
			return release, false, nil
		}
		release()
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
	}
}

// nextDeleteToken mints a claim owner token for one folder-tree
// delete operation.
func nextDeleteToken() uint64 {
	deleteInProgress.Lock()
	defer deleteInProgress.Unlock()
	deleteInProgress.token++
	return deleteInProgress.token
}

// uploadDestRegistry tracks destinations with an upload Drive
// leg in flight (round 13 M1). A folder delete claiming a
// destination with a leg in flight conflicts (409, retry after
// the upload) instead of enumerating around it and deleting
// the folder under the landing file — or reporting the upload
// a success and then deleting its file with the tree. The top
// claim snapshots the in-flight destinations: a destination
// inside the tree conflicts at its enumeration claim even if
// the leg finished while enumeration was still walking toward
// it (the landed file must not be silently deleted by a
// delete that started before the upload completed; the user
// retries the delete knowingly). Registration is atomic
// against claims via mutationGate (see registerUploadDest).
var uploadDestRegistry = struct {
	sync.Mutex
	byDest map[string]int
}{byDest: map[string]int{}}

// registerUploadDest registers dest as having an upload leg in
// flight and returns the release func. The caller must hold
// mutationGate's read side and have just proven dest is not
// delete-blocked (or proven the registry unchanged since that
// check via the generation): that is what makes
// check+register atomic against a claim registering.
func registerUploadDest(dest string) func() {
	uploadDestRegistry.Lock()
	uploadDestRegistry.byDest[dest]++
	uploadDestRegistry.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			uploadDestRegistry.Lock()
			if uploadDestRegistry.byDest[dest] <= 1 {
				delete(uploadDestRegistry.byDest, dest)
			} else {
				uploadDestRegistry.byDest[dest]--
			}
			uploadDestRegistry.Unlock()
		})
	}
}

func uploadDestActive(dest string) bool {
	uploadDestRegistry.Lock()
	defer uploadDestRegistry.Unlock()
	return uploadDestRegistry.byDest[dest] > 0
}

// uploadDestInTree reports whether any in-flight (or
// snapshot-at-delete-start) upload destination is one of the
// tree folders. Backstop for a destination folder enumeration
// could not see (invisible to the enumerating account), checked
// before the delete phase and before deleting the top folder.
func uploadDestInTree(treeFolders map[string]bool, snapshot map[string]struct{}) bool {
	for dest := range snapshot {
		if treeFolders[dest] {
			return true
		}
	}
	uploadDestRegistry.Lock()
	defer uploadDestRegistry.Unlock()
	for dest := range uploadDestRegistry.byDest {
		if treeFolders[dest] {
			return true
		}
	}
	return false
}

// deleteClaimResult distinguishes why a claim failed so the
// handler can answer honestly (another delete vs an upload in
// flight into the tree).
type deleteClaimResult int

const (
	claimOK deleteClaimResult = iota
	claimConflictDelete
	claimConflictUpload
)

// claimFolderDeleteBatchCtx claims a page of descendant
// folders under ONE mutationGate write acquisition
// (round 14 M1: a claim per folder took the gate write
// side + bumped the registry generation per descendant,
// so concurrent mutations almost always saw a
// generation change and re-ran their ancestor walk, and
// each claim queued behind them), with a ctx-aware gate
// acquisition (round 37 M1): the enumeration claim
// queueing behind mutations is bound by the delete's
// overall deadline like every other phase. A ctx error
// registers nothing. Returns the ids actually claimed
// (for release) even on conflict. Re-claiming by the
// same token is a no-op success; uploadSnapshot is the
// in-flight-destination snapshot taken at the top claim.
// Round 42 low: the non-ctx claim wrappers were dead
// production code (only tests called them) and are gone.
func claimFolderDeleteBatchCtx(ctx context.Context, ids []string, token uint64, uploadSnapshot map[string]struct{}) ([]string, deleteClaimResult, error) {
	if len(ids) == 0 {
		return nil, claimOK, nil
	}
	release, err := acquireMutationGateWrite(ctx)
	if err != nil {
		return nil, claimOK, err
	}
	defer release()
	claimed := make([]string, 0, len(ids))
	for _, id := range ids {
		if result := claimFolderDeleteLocked(id, token, uploadSnapshot); result != claimOK {
			return claimed, result, nil
		}
		claimed = append(claimed, id)
	}
	return claimed, claimOK, nil
}

// claimFolderDeleteTopCtx claims the delete's top folder
// and, in the same gate critical section, snapshots the
// in-flight upload destinations (see uploadDestRegistry),
// with a ctx-aware gate acquisition (round 37 M1). The
// snapshot is nil when no upload leg is in flight -- the
// common case allocates nothing.
func claimFolderDeleteTopCtx(ctx context.Context, id string, token uint64) (map[string]struct{}, deleteClaimResult, error) {
	release, err := acquireMutationGateWrite(ctx)
	if err != nil {
		return nil, claimOK, err
	}
	defer release()
	if result := claimFolderDeleteLocked(id, token, nil); result != claimOK {
		return nil, result, nil
	}
	uploadDestRegistry.Lock()
	defer uploadDestRegistry.Unlock()
	if len(uploadDestRegistry.byDest) == 0 {
		return nil, claimOK, nil
	}
	snapshot := make(map[string]struct{}, len(uploadDestRegistry.byDest))
	for dest := range uploadDestRegistry.byDest {
		snapshot[dest] = struct{}{}
	}
	return snapshot, claimOK, nil
}

// claimFolderDeleteLocked registers the claim; caller holds
// mutationGate's write side.
func claimFolderDeleteLocked(id string, token uint64, uploadSnapshot map[string]struct{}) deleteClaimResult {
	if _, inSnapshot := uploadSnapshot[id]; inSnapshot {
		return claimConflictUpload
	}
	if uploadDestActive(id) {
		return claimConflictUpload
	}
	deleteInProgress.Lock()
	defer deleteInProgress.Unlock()
	if owner, ok := deleteInProgress.ids[id]; ok {
		if owner == token {
			return claimOK
		}
		return claimConflictDelete
	}
	deleteInProgress.ids[id] = token
	deleteClaimCount.Add(1)
	deleteRegistryGen.Add(1)
	return claimOK
}

// releaseFolderDeleteToken releases only claims held by token.
func releaseFolderDeleteToken(token uint64, ids []string) {
	deleteInProgress.Lock()
	released := false
	for _, id := range ids {
		if deleteInProgress.ids[id] == token {
			delete(deleteInProgress.ids, id)
			deleteClaimCount.Add(-1)
			released = true
		}
	}
	deleteInProgress.Unlock()
	if released {
		deleteRegistryGen.Add(1)
	}
}

type deleteNode struct {
	id     string
	parent string // first enumerating parent folder id
	// parents is EVERY parent link enumeration observed
	// for this node (round 42 M2). A multi-parent item
	// whose first-seen parent moved out of the tree was
	// dropped by the pre-verify kept filter even though
	// another parent was still in-tree; the all-account
	// cross-check then listed that in-tree parent, saw
	// the item as an outside child, and aborted 502 --
	// identically on every retry, since enumeration
	// re-attributed the same first parent each time.
	// Kept/reverify decisions now ask anyParentOK.
	parents  []string
	owner    string // normalized; "" = unknown (shared drive), proven via capabilities/canDelete before delete
	size     int64  // bytes freed by deleting (0 for folders); cancels pending quota deductions (round 33 M2)
	depth    int
	isFolder bool
}

// anyParentOK reports whether any observed parent link
// satisfies ok (round 42 M2); nodes built without a
// parents list (tests, older paths) fall back to the
// single enumerating parent.
func (n deleteNode) anyParentOK(ok func(parent string) bool) bool {
	if len(n.parents) == 0 {
		return ok(n.parent)
	}
	for _, parent := range n.parents {
		if ok(parent) {
			return true
		}
	}
	return false
}

// allParents lists every observed parent link, with
// the single-parent fallback (round 42 M2).
func (n deleteNode) allParents() []string {
	if len(n.parents) == 0 {
		return []string{n.parent}
	}
	return n.parents
}

// mergeDeleteNodeParents adds parent links to a node,
// deduplicated (round 42 M2). Parent lists are tiny
// (Drive multi-parent items), so linear dedup.
func mergeDeleteNodeParents(n *deleteNode, parents []string) {
	for _, parent := range parents {
		if parent == "" {
			continue
		}
		seen := false
		for _, have := range n.parents {
			if have == parent {
				seen = true
				break
			}
		}
		if !seen {
			n.parents = append(n.parents, parent)
		}
	}
}

// enumerationBudget is the shared descendant budget across the
// parallel enumeration workers (round 13 M2). Previously each
// listChildren call got the full cap as its own budget and a
// whole BFS level's children were retained before processing,
// so a wide level could retain ~1M entries before the cap was
// checked. Now every page seen charges the one atomic budget
// before it is handed to processing, page sizes shrink as the
// budget drains, and pages are processed incrementally as they
// arrive — retained entries stay within the cap plus one page
// per worker of overshoot already charged and discarded.
type enumerationBudget struct {
	limit int64
	used  atomic.Int64
}

// charge records n seen entries; false when the cap is exceeded.
func (b *enumerationBudget) charge(n int) bool {
	return b.used.Add(int64(n)) <= b.limit
}

// pageSize caps the next page request at what the budget can
// still accept (+1 to prove overflow), at most 1000.
func (b *enumerationBudget) pageSize() int64 {
	rem := b.limit - b.used.Load() + 1
	if rem > 1000 {
		rem = 1000
	}
	if rem < 1 {
		rem = 1
	}
	return rem
}

// listChildrenPages pages one folder's children (incl. trashed),
// charging the shared budget per page and emitting each page for
// incremental processing instead of retaining the folder's whole
// child list. Stops with errTooManyDescendants as soon as the
// budget is exceeded.
func listChildrenPages(ctx context.Context, svc *gdrive.Service, folderID string, budget *enumerationBudget, emit func([]*gdrive.File) error) error {
	return listChildrenQueryPages(ctx, svc,
		"'"+escapeDriveQueryValue(folderID)+"' in parents",
		"nextPageToken, files(id, mimeType, size, quotaBytesUsed, parents, owners(emailAddress))",
		budget, emit)
}

// listChildrenPagesFrom is listChildrenPages resuming at
// a page token (round 38 low, see
// listChildrenQueryPagesFrom).
func listChildrenPagesFrom(ctx context.Context, svc *gdrive.Service, folderID string, budget *enumerationBudget, startToken string, emit func([]*gdrive.File) error) (string, error) {
	return listChildrenQueryPagesFrom(ctx, svc,
		"'"+escapeDriveQueryValue(folderID)+"' in parents",
		"nextPageToken, files(id, mimeType, size, quotaBytesUsed, parents, owners(emailAddress))",
		budget, startToken, emit)
}

// deleteListCallCounter counts listing page calls for
// one delete operation (round 38 false-413 model: the
// handler measures enumeration latency per listing call
// to scale the estimate). Carried in ctx so every
// listing helper counts without signature churn; absent
// (other callers/tests) means no counting.
type deleteListCallCounter struct {
	n          atomic.Int64
	totalNanos atomic.Int64
	// Round 40 low: successful-call sample, kept apart
	// from the total. Cannot-see refusals return fast,
	// so a sample mixed with them dragged measured
	// latency down and scaleDown shrank the estimate on
	// the strength of calls that never listed anything.
	okN       atomic.Int64
	okNanos   atomic.Int64
	inflight  atomic.Int64
	maxFlight atomic.Int64
}

type deleteListCallCounterKey struct{}

func withDeleteListCallCounter(ctx context.Context) (context.Context, *deleteListCallCounter) {
	c := &deleteListCallCounter{}
	return context.WithValue(ctx, deleteListCallCounterKey{}, c), c
}

// beginDeleteListCall counts one listing page call and
// returns its finish func (round 39 M2): measured
// latency is total call duration / calls -- the ACTUAL
// per-call latency at whatever concurrency enumeration
// really reached. The old elapsed x 32 / calls assumed
// saturated 32-way concurrency, so a narrow-level tree
// (actual concurrency ~8) overestimated latency ~4x and
// the estimate refused trees that fit.
func beginDeleteListCall(ctx context.Context) func(error) {
	c, ok := ctx.Value(deleteListCallCounterKey{}).(*deleteListCallCounter)
	if !ok || c == nil {
		return func(error) {}
	}
	c.n.Add(1)
	cur := c.inflight.Add(1)
	for {
		max := c.maxFlight.Load()
		if cur <= max || c.maxFlight.CompareAndSwap(max, cur) {
			break
		}
	}
	start := time.Now()
	return func(err error) {
		dur := int64(time.Since(start))
		c.totalNanos.Add(dur)
		if err == nil {
			c.okN.Add(1)
			c.okNanos.Add(dur)
		}
		c.inflight.Add(-1)
	}
}

// okSample is the successful listing-call count: the
// sample size scaleDown and the depth pace may trust
// (round 40 low, see the counter fields).
func (c *deleteListCallCounter) okSample() int64 {
	if c == nil {
		return 0
	}
	return c.okN.Load()
}

// measuredLatency is the mean SUCCESSFUL listing-call
// duration (round 40 low: fast cannot-see refusals no
// longer dilute it), or 0 with no successful sample.
func (c *deleteListCallCounter) measuredLatency() time.Duration {
	if c == nil || c.okN.Load() == 0 {
		return 0
	}
	return time.Duration(c.okNanos.Load() / c.okN.Load())
}

// okSnapshot returns the successful-call count and
// total duration, for per-level latency deltas
// (round 41 low: depth pace from the LAST level's
// latency, not the whole enumeration's mean -- a wide
// early level at one latency and a deep chain at
// another averaged into a pace neither level had).
func (c *deleteListCallCounter) okSnapshot() (int64, int64) {
	if c == nil {
		return 0, 0
	}
	return c.okN.Load(), c.okNanos.Load()
}

// parentsOrQuery builds a batch children query for a chunk
// of folders (round 35 H1/H3): one list call returns the
// children of up to enumChunkFolders parents (each child
// carries its parents for attribution), instead of one
// list call per folder. Drive query length stays ~1.5KB
// at the chunk size used.
func parentsOrQuery(ids []string) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = "'" + escapeDriveQueryValue(id) + "' in parents"
	}
	return strings.Join(parts, " or ")
}

// enumChunkFolders is the OR-parents chunk size for batch
// enumeration / chain verification / cross-check listings.
const enumChunkFolders = 20

// crossCheckChunkFolders is the (slightly larger) chunk
// for the all-account cross-check, whose listings early-
// exit on the first outside child.
const crossCheckChunkFolders = 25

func listChildrenQueryPages(ctx context.Context, svc *gdrive.Service, query, fields string, budget *enumerationBudget, emit func([]*gdrive.File) error) error {
	_, err := listChildrenQueryPagesFrom(ctx, svc, query, fields, budget, "", emit)
	return err
}

// listChildrenQueryPagesFrom is listChildrenQueryPages
// resuming at startToken and returning the token of the
// page that failed (round 38 low): a transient failure
// AFTER pages were emitted previously restarted the
// listing from page one on retry, re-emitting every
// page (dedup covered correctness, but claim/budget
// churn and duplicate work on a wide folder were free
// amplification, and a listing that kept failing late
// never progressed). The returned token resumes at the
// failed page; "" with a nil error means complete.
func listChildrenQueryPagesFrom(ctx context.Context, svc *gdrive.Service, query, fields string, budget *enumerationBudget, startToken string, emit func([]*gdrive.File) error) (string, error) {
	pageToken := startToken
	emptyPages := 0
	for {
		if ctx.Err() != nil {
			return pageToken, ctx.Err()
		}
		call := svc.Files.List().
			Q(query).
			PageSize(budget.pageSize()).
			Fields(googleapi.Field(fields)).
			SupportsAllDrives(true).
			IncludeItemsFromAllDrives(true)
		if pageToken != "" {
			call = call.PageToken(pageToken)
		}
		finishListCall := beginDeleteListCall(ctx)
		pageCtx, cancel := context.WithTimeout(ctx, driveCallTimeout)
		res, err := call.Context(pageCtx).Do()
		cancel()
		finishListCall(err)
		if err != nil {
			return pageToken, err
		}
		if !budget.charge(len(res.Files)) {
			return pageToken, errTooManyDescendants
		}
		if len(res.Files) > 0 {
			emptyPages = 0
			if err := emit(res.Files); err != nil {
				return pageToken, err
			}
		} else if res.NextPageToken != "" {
			// Empty pages charge no budget: a token stream
			// of them would page forever (round 14 low).
			emptyPages++
			if emptyPages > 3 {
				return pageToken, errors.New("drive listing returned repeated empty pages")
			}
		}
		if res.NextPageToken == "" {
			return "", nil
		}
		pageToken = res.NextPageToken
	}
}

// listingBudget is a fresh PER-LISTING gross budget
// (round 35 low): the old shared budget charged union
// duplicates from every account against one cap, so a
// wide top level listed through all pooled accounts (or a
// tree listed through top+owner) false-refused well
// inside the unique descendant cap. Gross work per
// listing stays bounded (an endless duplicate token
// stream still errors); the unique cap is enforced on
// retained nodes during processing.
func listingBudget() *enumerationBudget {
	return &enumerationBudget{limit: int64(maxDeleteDescendants)*4 + 1024}
}

// normalizeEmailFast is drive.NormalizeAccountEmail without the
// allocation when the address is already normalized (the common
// case in listings/enumeration, where it ran per entry).
func normalizeEmailFast(email string) string {
	for i := 0; i < len(email); i++ {
		c := email[i]
		if c >= 0x80 || (c >= 'A' && c <= 'Z') {
			return drive.NormalizeAccountEmail(email)
		}
		if (i == 0 || i == len(email)-1) &&
			(c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f') {
			return drive.NormalizeAccountEmail(email)
		}
	}
	return email
}

// enumerateDescendants lists every descendant of folderID (including
// trashed ones — permanent delete must free their quota too) via
// svc, BFS level by level with bounded parallel listing. Pages are
// processed incrementally as workers produce them (round 13 M2):
// visited/claim/node bookkeeping happens per page on this
// goroutine, so no level's full child set is ever retained, and
// the shared enumerationBudget caps total seen entries across all
// workers. Shortcuts are leaves. Cycles/multi-parent duplicates
// are visited once. claim is called for each descendant folder as
// discovered; its error aborts enumeration before anything is
// deleted.
func enumerateDescendants(ctx context.Context, svc *gdrive.Service, folderID string, claim func(ids []string) error) ([]deleteNode, error) {
	return enumerateDescendantsSvc(ctx, svc, folderID, claim, nil)
}

// enumService is one account service enumeration may list
// through, with the stamp auth errors must be attributed to.
type enumService struct {
	svc   *gdrive.Service
	stamp drive.HealthStamp
}

// enumError carries the stamp of the account whose listing
// failed, so the caller attributes auth errors to that
// account, not the top owner (round 34 low).
type enumError struct {
	stamp drive.HealthStamp
	err   error
	// also carries other accounts' failures from the
	// same parallel listing round (round 38 low:
	// health-mark every relevant account, not only the
	// first/fatal error's stamp).
	also []enumStampErr
}

type enumStampErr struct {
	stamp drive.HealthStamp
	err   error
}

func (e *enumError) Error() string { return e.err.Error() }
func (e *enumError) Unwrap() error { return e.err }

// enumerateDescendantsSvc is enumerateDescendants with an
// optional per-folder service set (round 33 M5, unioned round
// 34): a descendant folder owned by another pooled account
// is listed through BOTH the top service and its owner's
// service, because visibility is asymmetric -- children of a
// folder not shared with the top owner are invisible to the
// top owner's listing, and children shared only with the top
// owner are invisible to the folder owner's listing.
// Listing through only one (the round-33 owner override)
// missed the other side's children, deleted the folder
// around them, and orphaned them while claiming success.
// Pages from both services dedup through the visited set.
// svcForFolder returns the services to list a folder
// through; nil/empty keeps svc alone (unknown/foreign owner:
// the delete is refused later anyway, and the empty-check
// remains the backstop). A definitive 403/404 from one
// service (that account cannot see the folder at all) is
// ignored when another service listed successfully; a
// transient failure fails enumeration closed, since the
// failed side's children might be the missed ones.
func enumerateDescendantsSvc(ctx context.Context, svc *gdrive.Service, folderID string, claim func(ids []string) error, svcForFolder func(id, owner string) []enumService) ([]deleteNode, error) {
	return enumerateDescendantsSvcCache(ctx, svc, folderID, claim, svcForFolder, nil)
}

// enumerateDescendantsSvcCache is enumerateDescendantsSvc
// sharing the delete operation's cannot-see cache
// (round 37 H1): folders an account proved it cannot
// see are filtered out of that account's later batch
// queries instead of re-triggering the per-folder
// fallback on every pass.
func enumerateDescendantsSvcCache(ctx context.Context, svc *gdrive.Service, folderID string, claim func(ids []string) error, svcForFolder func(id, owner string) []enumService, cache *cannotSeeCache) ([]deleteNode, error) {
	nodes := make([]deleteNode, 0, 1024)
	// visited maps id -> index into nodes (-1 for the
	// top folder), so a duplicate sighting can merge
	// its parent links into the existing node instead
	// of dropping them (round 42 M2).
	visited := make(map[string]int, 1024)
	visited[folderID] = -1
	// Owner emails repeat across a tree; intern the normalized
	// form instead of allocating it per node.
	var ownerIntern map[string]string
	internOwner := func(raw string) string {
		if raw == "" {
			return ""
		}
		if ownerIntern == nil {
			ownerIntern = map[string]string{}
		}
		if normalized, ok := ownerIntern[raw]; ok {
			return normalized
		}
		normalized := normalizeEmailFast(raw)
		ownerIntern[raw] = normalized
		return normalized
	}
	type queueItem struct {
		id    string
		owner string
		depth int
	}
	level := []queueItem{{id: folderID}}
	// Round 39 M6: pace from the LAST completed level,
	// not total elapsed. A wide early level's parallel
	// work inflated the old elapsed/depth pace and
	// false-aborted deep trees that fit; a width>=5
	// chain never aborted at all and expired as 502.
	var lastLevelDur time.Duration
	var lastLevelWaves int
	var lastLevelLatency time.Duration
	listCounter, _ := ctx.Value(deleteListCallCounterKey{}).(*deleteListCallCounter)
	// Round 38 low: svcForFolder depends only on the
	// folder owner (top level aside); cache per owner
	// instead of allocating a service slice per folder.
	svcByOwner := map[string][]enumService{}
	var svcByOwnerMu sync.Mutex
	for len(level) > 0 {
		// Round 38 M4, pace fixed round 39 M6: a deep
		// tree deletes one serial level at a time (~6
		// latencies/level) however wide each level is.
		// If the LAST level's measured pace already
		// proves the serial delete phase cannot fit the
		// remaining overall budget even if the tree
		// ended here, abort now with an honest too-deep
		// verdict instead of expiring (502) on every
		// identical retry. Per-call latency is the last
		// level's wall divided by its worker waves, so
		// wide parallel levels do not inflate it, and
		// width>=5 chains are covered too. The depth
		// floor (64) keeps shallow trees -- whose serial
		// term is small in absolute terms -- out.
		if level[0].depth >= 64 && lastLevelDur > 0 {
			// Round 40 M2 + round 41 low: pace latency
			// from the LAST level's measured per-call
			// listing latency -- it accounts for the
			// actual job count, fallback serial calls
			// and real concurrency, none of which level
			// wall / assumed waves could see, and unlike
			// the whole-enumeration mean it is the pace
			// the deep levels are actually running at
			// now. The waves fallback uses the ACTUAL
			// job count.
			paceDur, paceWaves := lastLevelDur, lastLevelWaves
			if lastLevelLatency > 0 {
				paceDur, paceWaves = lastLevelLatency, 1
			}
			if deadline, ok := ctx.Deadline(); ok &&
				deletePaceTooDeep(level[0].depth, paceDur, paceWaves, time.Until(deadline)) {
				return nil, errDeleteTooDeep
			}
		}
		levelStart := time.Now()
		levelOkN, levelOkNanos := listCounter.okSnapshot()
		levelCtx, cancelLevel := context.WithCancel(ctx)
		// Chunk the level for batch OR-parents listings
		// (round 35 H3): a 10000-folder level is ~500 list
		// calls per service instead of 10000.
		var chunks [][]queueItem
		for i := 0; i < len(level); i += enumChunkFolders {
			j := i + enumChunkFolders
			if j > len(level) {
				j = len(level)
			}
			chunks = append(chunks, level[i:j])
		}
		type page struct {
			chunk    []queueItem
			depthOf  map[string]int
			children []*gdrive.File
			err      error
		}
		pages := make(chan page, deleteParallelism)
		// listSem bounds concurrent per-service listings
		// across the whole level (round 36 medium): the
		// services for one chunk list in parallel (the top
		// level unions every pooled account into ONE chunk,
		// previously listed sequentially -- an empty folder
		// cost ~37 sequential list calls), while the total
		// in-flight listings stay at deleteParallelism.
		listSem := make(chan struct{}, deleteParallelism)
		workers := deleteParallelism
		if workers > len(chunks) {
			workers = len(chunks)
		}
		// Round 40 M2: actual listing jobs this level
		// (sum of per-chunk service unions), for the pace
		// waves below.
		var levelJobs atomic.Int64
		var nextIdx atomic.Int64
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(nextIdx.Add(1) - 1)
					if i >= len(chunks) {
						return
					}
					chunk := chunks[i]
					// Union of services for this chunk:
					// top + each folder's owner (the
					// callback decides; for the top level
					// it returns every pooled account,
					// round 35 medium, so a top child
					// invisible to the top owner is still
					// enumerated and deleted via its
					// owner).
					var listSvcs []enumService
					for _, cur := range chunk {
						var svcs []enumService
						if svcForFolder != nil {
							if cur.id != folderID {
								svcByOwnerMu.Lock()
								cached, ok := svcByOwner[cur.owner]
								svcByOwnerMu.Unlock()
								if ok {
									svcs = cached
								} else {
									svcs = svcForFolder(cur.id, cur.owner)
									svcByOwnerMu.Lock()
									svcByOwner[cur.owner] = svcs
									svcByOwnerMu.Unlock()
								}
							} else {
								svcs = svcForFolder(cur.id, cur.owner)
							}
						}
						if len(svcs) == 0 {
							svcs = []enumService{{svc: svc}}
						}
						for _, es := range svcs {
							if es.svc == nil {
								continue
							}
							// Linear dedup: chunk service sets are
							// tiny; a map per chunk was pure churn.
							seen := false
							for _, have := range listSvcs {
								if have.svc == es.svc {
									seen = true
									break
								}
							}
							if !seen {
								listSvcs = append(listSvcs, es)
							}
						}
					}
					chunkIDs := make([]string, len(chunk))
					// Round 38 low: parent-depth map built once
					// per chunk, not once per page in processing.
					depthOf := make(map[string]int, len(chunk))
					for k, cur := range chunk {
						chunkIDs[k] = cur.id
						depthOf[cur.id] = cur.depth
					}
					emit := func(children []*gdrive.File) error {
						select {
						case pages <- page{chunk: chunk, depthOf: depthOf, children: children}:
							return nil
						case <-levelCtx.Done():
							return levelCtx.Err()
						}
					}
					// listVia lists the chunk through one service,
					// transient-retried (round 37: also after pages landed)
					// yet (round 35 low: a retry after pages landed
					// would re-emit duplicates; dedup covers it, but
					// the gross budget and claim churn are avoidable).
					listVia := func(es enumService) error {
						var lerr error
						// Round 38 low: resume tokens survive
						// transient retries (batch + per-folder
						// fallback), so a failure after pages
						// landed does not re-emit them.
						resumeToken := ""
						// Round 39 M7: the resume token belongs
						// to the exact query that minted it. A
						// retry whose filtered id set shrank
						// (new cannot-see marks from the
						// fallback) must NOT reuse the old
						// token against the new query -- Drive
						// may 400 it or page-shift past
						// children. Reset on any id-set change.
						prevIDsKey := ""
						fallbackTokens := map[string]string{}
						fallbackDone := map[string]bool{}
						for attempt := 0; ; attempt++ {
							emitTracked := func(children []*gdrive.File) error {
								return emit(children)
							}
							ids := cache.filter(es.svc, chunkIDs)
							if len(ids) == 0 {
								return errCannotSeeChunk
							}
							if key := strings.Join(ids, "\x00"); key != prevIDsKey {
								if prevIDsKey != "" {
									resumeToken = ""
								}
								prevIDsKey = key
							}
							resumeToken, lerr = listChildrenQueryPagesFrom(levelCtx, es.svc,
								parentsOrQuery(ids),
								"nextPageToken, files(id, mimeType, size, quotaBytesUsed, parents, owners(emailAddress))",
								listingBudget(), resumeToken, emitTracked)
							if lerr == nil {
								cache.noteBatchSuccess(es.svc, ids)
							}
							if lerr != nil && isCannotSeeDriveError(lerr) && len(ids) == 1 {
								cache.noteCannotSee(es.svc, ids[0])
							}
							if lerr != nil && isCannotSeeDriveError(lerr) &&
								len(ids) > 1 {
								cache.noteFallback()
								// A batch query naming a parent this
								// account cannot see may be refused
								// whole (round 35, emitted-pages case
								// round 36 H1): fall back to per-folder
								// listings through this service,
								// preserving cannot-see semantics
								// folder by folder. Pages already
								// emitted dedup in processing.
								lerr = nil
								answered := false
								var cannotSeeIDs, attemptedIDs []string
								for _, curID := range ids {
									if fallbackDone[curID] {
										answered = true
										continue
									}
									attemptedIDs = append(attemptedIDs, curID)
									var ferr error
									fallbackTokens[curID], ferr = listChildrenPagesFrom(levelCtx, es.svc, curID,
										listingBudget(), fallbackTokens[curID], emitTracked)
									if ferr == nil {
										fallbackDone[curID] = true
										answered = true
										continue
									}
									if !isCannotSeeDriveError(ferr) {
										// Auth / transient / quota
										// (round 36 H3) / budget /
										// cancelled: fail closed.
										attemptedIDs = attemptedIDs[:len(attemptedIDs)-1]
										lerr = ferr
										break
									}
									// cannot-see this folder:
									// other services cover it.
									cannotSeeIDs = append(cannotSeeIDs, curID)
								}
								cache.noteFallbackResult(es.svc, attemptedIDs, cannotSeeIDs)
								if lerr == nil && !answered {
									lerr = errCannotSeeChunk
								}
							}
							// Round 37 low: transient failure AFTER pages
							// were emitted is retried too -- processing
							// dedups re-emits through the visited set.
							if lerr == nil || attempt >= 2 ||
								!isTransientDriveError(lerr) || levelCtx.Err() != nil {
								break
							}
							timer := time.NewTimer(deleteRetryBackoff << attempt)
							select {
							case <-timer.C:
							case <-levelCtx.Done():
								timer.Stop()
							}
							if levelCtx.Err() != nil {
								break
							}
						}
						return lerr
					}
					levelJobs.Add(int64(len(listSvcs)))
					// Parallel per service (round 36 medium), bounded
					// by listSem across the level.
					results := make([]error, len(listSvcs))
					var svcWg sync.WaitGroup
					for k, es := range listSvcs {
						svcWg.Add(1)
						go func(k int, es enumService) {
							defer svcWg.Done()
							select {
							case listSem <- struct{}{}:
								defer func() { <-listSem }()
							case <-levelCtx.Done():
								results[k] = levelCtx.Err()
								return
							}
							results[k] = listVia(es)
						}(k, es)
					}
					svcWg.Wait()
					succeeded := false
					var firstErr error
					var fatalErr error
					for k, lerr := range results {
						if lerr == nil {
							succeeded = true
							continue
						}
						if firstErr == nil {
							firstErr = &enumError{stamp: listSvcs[k].stamp, err: lerr}
						}
						if isAuthDriveError(lerr) && fatalErr == nil {
							// Round 35 H2: a dead grant fails
							// enumeration closed even when another
							// account listed fine -- the dead account
							// may own exactly the children nobody
							// else can see.
							fatalErr = &enumError{stamp: listSvcs[k].stamp, err: lerr}
						}
					}
					if fatalErr == nil {
						for k, lerr := range results {
							if lerr == nil || isCannotSeeDriveError(lerr) ||
								errors.Is(lerr, errCannotSeeChunk) {
								continue
							}
							// Transient, quota/daily-limit 403
							// (round 36 H3), budget overflow, or
							// cancellation: the failed side may hold
							// children the other side cannot see.
							// Fail closed, attributed to this account.
							fatalErr = &enumError{stamp: listSvcs[k].stamp, err: lerr}
							break
						}
					}
					err := fatalErr
					if err == nil && !succeeded {
						err = firstErr
					}
					if ee, ok := err.(*enumError); ok {
						// Round 38 low: attach every other
						// account's definitive failure from
						// this round so the caller health-
						// marks all of them, not just the
						// fatal/first stamp.
						for k, lerr := range results {
							if lerr == nil || isCannotSeeDriveError(lerr) ||
								errors.Is(lerr, errCannotSeeChunk) ||
								listSvcs[k].stamp.Email == ee.stamp.Email {
								continue
							}
							ee.also = append(ee.also, enumStampErr{
								stamp: listSvcs[k].stamp, err: lerr})
						}
					}
					if err != nil {
						select {
						case pages <- page{chunk: chunk, err: err}:
						case <-levelCtx.Done():
						}
						return
					}
				}
			}()
		}
		go func() {
			wg.Wait()
			close(pages)
		}()
		var next []queueItem
		var pageFolders []string
		var firstErr error
		for p := range pages {
			if firstErr != nil {
				continue // drain/discard while workers wind down
			}
			if p.err != nil {
				firstErr = p.err
				cancelLevel()
				continue
			}
			// Parent attribution for batch pages: the
			// child's parents intersected with the chunk.
			chunkDepth := p.depthOf
			parentOf := func(f *gdrive.File) (string, int) {
				for _, parent := range f.Parents {
					if depth, ok := chunkDepth[parent]; ok {
						return parent, depth
					}
				}
				// No parent attribution (should not
				// happen with the parents field
				// requested): attribute to the chunk's
				// first folder rather than dropping a
				// real descendant.
				return p.chunk[0].id, p.chunk[0].depth
			}
			if claim != nil {
				pageFolders = pageFolders[:0]
				for _, f := range p.children {
					if f == nil || f.Id == "" || f.MimeType != drive.FolderMimeType {
						continue
					}
					if _, seen := visited[f.Id]; !seen {
						pageFolders = append(pageFolders, f.Id)
					}
				}
				if len(pageFolders) > 0 {
					if err := claim(pageFolders); err != nil {
						firstErr = err
						cancelLevel()
						continue
					}
				}
			}
			for _, f := range p.children {
				if f == nil || f.Id == "" {
					continue
				}
				if idx, seen := visited[f.Id]; seen {
					// Duplicate sighting (multi-parent
					// item, or the same chunk listed
					// through two services): merge every
					// parent link this sighting reports
					// into the existing node (round 42
					// M2), so a later move-out of the
					// first-seen parent does not drop an
					// item another in-tree parent holds.
					if idx >= 0 {
						mergeDeleteNodeParents(&nodes[idx], f.Parents)
						if len(f.Parents) == 0 {
							parentID, _ := parentOf(f)
							mergeDeleteNodeParents(&nodes[idx], []string{parentID})
						}
					}
					continue
				}
				visited[f.Id] = len(nodes)
				isFolder := f.MimeType == drive.FolderMimeType
				owner := ""
				for _, o := range f.Owners {
					if o != nil && o.EmailAddress != "" {
						owner = internOwner(o.EmailAddress)
						if owner != "" {
							break
						}
					}
				}
				nodeSize := f.Size
				if f.QuotaBytesUsed > nodeSize {
					nodeSize = f.QuotaBytesUsed
				}
				parentID, parentDepth := parentOf(f)
				node := deleteNode{id: f.Id, parent: parentID, owner: owner, size: nodeSize, depth: parentDepth + 1, isFolder: isFolder}
				mergeDeleteNodeParents(&node, f.Parents)
				mergeDeleteNodeParents(&node, []string{parentID})
				nodes = append(nodes, node)
				if len(nodes) > maxDeleteDescendants {
					firstErr = errTooManyDescendants
					cancelLevel()
					break
				}
				if isFolder {
					next = append(next, queueItem{id: f.Id, owner: owner, depth: parentDepth + 1})
				}
			}
		}
		cancelLevel()
		if firstErr != nil {
			return nil, firstErr
		}
		lastLevelDur = time.Since(levelStart)
		// Waves this level's listings occupied, from the
		// ACTUAL job count (round 40 M2): the old model
		// assumed at most 2 services per chunk (top+owner),
		// but a chunk of 20 folders with rotating owners
		// unions up to every pooled account (12) -- a
		// 156-folder level at depth 63 with 2s latency
		// measured ~6s wall over 3 real waves, was read
		// as 1 wave of 6s/call, and pace-aborted 413
		// too-deep although the ~375-node tree fit, on
		// every identical retry.
		lastLevelWaves = ceilDiv(int(levelJobs.Load()), deleteParallelism)
		if lastLevelWaves < 1 {
			lastLevelWaves = 1
		}
		// This level's own per-call latency (round 41
		// low), from the successful-call delta across
		// the level -- but only from a level that did
		// not saturate the worker pool: a wide level's
		// per-call latency is contention-inflated and
		// says nothing about the serial per-level pace
		// the depth check prices, so a saturated level
		// keeps the previous narrow level's latency
		// instead of false-aborting a fitting tree.
		if okN, okNanos := listCounter.okSnapshot(); okN > levelOkN &&
			levelJobs.Load() <= int64(deleteParallelism) {
			lastLevelLatency = time.Duration(
				(okNanos - levelOkNanos) / (okN - levelOkN))
		}
		level = next
	}
	return nodes, nil
}

// deletePaceTooDeep reports whether the serial delete
// phase for depth levels, at the per-call latency the
// last enumeration level measured, already exceeds the
// remaining budget (round 39 M6).
func deletePaceTooDeep(depth int, lastLevelDur time.Duration, lastLevelWaves int, remaining time.Duration) bool {
	if depth <= 0 || lastLevelDur <= 0 || remaining <= 0 {
		return false
	}
	if lastLevelWaves < 1 {
		lastLevelWaves = 1
	}
	latency := lastLevelDur / time.Duration(lastLevelWaves)
	reserve := time.Duration(depth) * deleteSerialCallsPerLevel * latency
	return reserve > remaining
}

// errCannotSeeChunk marks a batch listing where every
// per-folder fallback also answered cannot-see.
var errCannotSeeChunk = errors.New("account cannot see any folder in chunk")

var errTooManyDescendants = errors.New("too many descendants")

// errDeleteTooDeep: enumeration proved the tree is too
// deeply nested to delete within the overall budget
// (round 38 M4); honest 413, nothing deleted.
var errDeleteTooDeep = errors.New("folder tree too deep to delete at once")

// errDeleteConflict: a descendant folder is already claimed by
// an overlapping folder delete (round 12 M1).
var errDeleteConflict = errors.New("folder delete conflict")

// errDeleteUploadConflict: an upload leg into a folder in the
// tree is in flight (or was at delete start), round 13 M1.
var errDeleteUploadConflict = errors.New("folder delete conflicts with in-flight upload")

// folderHasOutsideChildren re-lists a folder via its owner's
// service right before deleting it (round 11 H1), paginating
// fully (round 13 low: the old single 100-entry page could miss
// an outside child past page one when the first 100 were all
// delete-set members, orphaning the 101st): any remaining child
// outside allowed — failed delete, concurrently added, invisible
// at enumeration — means deleting the folder would orphan that
// child to its owner's My Drive root. Remaining children inside
// allowed are multi-parent/cycle members scheduled for deletion
// too and must not deadlock the delete. Returns early on the
// first outside child; full pagination only when every remaining
// child is in the delete set.
func folderHasOutsideChildren(ctx context.Context, svc *gdrive.Service, folderID string, allowed map[string]bool) (bool, error) {
	return folderHasOutsideChildrenPage(ctx, svc, folderID, allowed, 1000)
}

func folderHasOutsideChildrenPage(ctx context.Context, svc *gdrive.Service, folderID string, allowed map[string]bool, pageSize int64) (bool, error) {
	pageToken := ""
	// Page cap (round 14 low): 10000 pages x 1000 = 10M
	// children is past any real folder; an endless token
	// stream (incl. empty pages) must error, not loop inside
	// the delete deadline burning calls.
	for page := 0; page < 10000; page++ {
		call := svc.Files.List().
			Q("'" + escapeDriveQueryValue(folderID) + "' in parents").
			PageSize(pageSize).
			Fields("nextPageToken, files(id)").
			SupportsAllDrives(true).
			IncludeItemsFromAllDrives(true)
		if pageToken != "" {
			call = call.PageToken(pageToken)
		}
		callCtx, cancel := context.WithTimeout(ctx, driveCallTimeout)
		res, err := call.Context(callCtx).Do()
		cancel()
		if err != nil {
			return false, err
		}
		for _, f := range res.Files {
			if f != nil && f.Id != "" && !allowed[f.Id] {
				return true, nil
			}
		}
		if res.NextPageToken == "" {
			return false, nil
		}
		pageToken = res.NextPageToken
	}
	return false, errors.New("drive listing exceeded page cap")
}

// folderStillHasChildren is folderHasOutsideChildren with no
// allowed set (the top folder: any remaining child blocks).
func folderStillHasChildren(ctx context.Context, svc *gdrive.Service, folderID string) (bool, error) {
	return folderHasOutsideChildren(ctx, svc, folderID, nil)
}

// folderHasOutsideChildrenAny checks the empty-folder
// invariant through several services (round 34): a child
// invisible to the folder's owner but visible to the top
// owner (asymmetric sharing) must block the folder delete
// just like an owner-visible one. A definitive 403/404 from
// one service (cannot see the folder) is ignored when
// another service answered; transient failures fail closed.
func folderHasOutsideChildrenAny(ctx context.Context, svcs []enumService, folderID string, allowed map[string]bool) (bool, error) {
	var firstErr *enumError
	var definitiveErr *enumError
	answered := false
	hasOutside := false
	for _, es := range svcs {
		has, err := folderHasOutsideChildren(ctx, es.svc, folderID, allowed)
		if err == nil {
			answered = true
			if has {
				// Round 36 low: do not return yet -- a
				// later service may be auth-dead or
				// quota-limited, and that verdict (with
				// its health mark) must not be masked
				// by the outside child found first.
				hasOutside = true
			}
			continue
		}
		if isTransientDriveError(err) || isAuthDriveError(err) ||
			!isCannotSeeDriveError(err) {
			// Round 35 H2 / round 36 H3: an auth-dead
			// or quota-limited account fails the
			// empty-check closed even when another
			// account answered -- its invisible
			// children are exactly the orphan risk.
			// Only a definitive cannot-see (narrow
			// whitelist) is ignorable. Round 38 low:
			// keep probing the remaining services so
			// every relevant account gets its health
			// mark (also), instead of returning on
			// the first definitive error.
			if definitiveErr == nil {
				definitiveErr = &enumError{stamp: es.stamp, err: err}
			} else {
				definitiveErr.also = append(definitiveErr.also,
					enumStampErr{stamp: es.stamp, err: err})
			}
			continue
		}
		if firstErr == nil {
			firstErr = &enumError{stamp: es.stamp, err: err}
		}
	}
	if definitiveErr != nil {
		return false, definitiveErr
	}
	if hasOutside {
		return true, nil
	}
	if answered {
		return false, nil
	}
	return false, firstErr
}

// errOutsideChild stops a cross-check listing at the
// first child outside the delete set.
var errOutsideChild = errors.New("child outside delete set")

// crossCheckFoldersAllAccounts lists the children of
// every folder in folderIDs (top + all kept subfolders)
// through EVERY pooled account, batch OR-parents per
// chunk (round 35 H1): a child invisible to the top owner
// and to its folder's owner -- owned by a third pooled
// account in a folder not shared back -- previously
// orphaned silently when its subfolder was deleted with a
// success claim, because only the top folder's direct
// children were cross-checked through all accounts.
// Returns the first outside child id found ("" if none).
// Auth/transient/quota failures fail closed with the
// failing account's stamp (H2, round 36 H3); a definitive
// cannot-see from one account is not evidence either way
// and is ignored -- judged per folder when a batch chunk
// is refused whole (round 36 H1). An outside child and an
// error can both be returned; the error wins.
// 429 retries are wait-capped so the cross-check cannot
// park the delete (round 35 low). Cost is controlled by
// chunking: ceil(folders/25) list calls per account,
// bounded-parallel across chunk x account.
func crossCheckFoldersAllAccounts(ctx context.Context, pool *drive.Pool, folderIDs []string, allowed map[string]bool) (string, error) {
	return crossCheckFoldersAllAccountsCache(ctx, pool, folderIDs, allowed, nil)
}

// crossCheckFoldersAllAccountsCache shares the delete
// operation's cannot-see cache (round 37 H1) and
// health-marks EVERY account that fails (round 37 low,
// completed round 38: cancelling remaining jobs once
// both verdicts were known left unprobed accounts
// unmarked, and the per-email marked set suppressed a
// later auth/quota mark when the account's first error
// was transient -- marks are now per error class, jobs
// skip only accounts already definitively failed or,
// once both verdicts are known, already probed).
func crossCheckFoldersAllAccountsCache(ctx context.Context, pool *drive.Pool, folderIDs []string, allowed map[string]bool, cache *cannotSeeCache) (string, error) {
	return crossCheckFoldersAllAccountsCacheFinal(ctx, pool, folderIDs, allowed, cache, false)
}

// crossCheckFoldersAllAccountsCacheFinal is the
// cross-check with final=true for the last check before
// a folder sub-batch / the top folder deletes (round
// 38 M3): aged cannot-see verdicts are re-probed
// (filterFinal) instead of filtering the account out.
func crossCheckFoldersAllAccountsCacheFinal(ctx context.Context, pool *drive.Pool, folderIDs []string, allowed map[string]bool, cache *cannotSeeCache, final bool) (string, error) {
	var svcs []enumService
	for _, email := range pool.Emails() {
		if svc, stamp := pool.ClientByEmailStamped(email); svc != nil {
			svcs = append(svcs, enumService{svc: svc, stamp: stamp})
		}
	}
	if len(svcs) == 0 || len(folderIDs) == 0 {
		return "", nil
	}
	type job struct {
		es    enumService
		chunk []string
		// preFiltered: chunk already went through the
		// final split below; the worker must not filter
		// it again (an aged id would survive filterFinal
		// anyway, but re-filtering the fresh batch after
		// queueing could only shrink it on verdicts that
		// aged in the queue -- the split at build time is
		// the honest window start).
		preFiltered bool
	}
	var jobs []job
	for i := 0; i < len(folderIDs); i += crossCheckChunkFolders {
		j := i + crossCheckChunkFolders
		if j > len(folderIDs) {
			j = len(folderIDs)
		}
		for _, es := range svcs {
			if !final {
				jobs = append(jobs, job{es: es, chunk: folderIDs[i:j]})
				continue
			}
			// Round 40 M4: aged cannot-see ids leave the
			// batch chunk and become individual parallel
			// jobs. Inside the chunk they refused the
			// batch whole and the fallback listed all 25
			// folders serially in one job, dominating
			// final-cross-check wall at sparse density
			// (~624s of a ~1,062s estimate at density
			// 0.01 / 5,000 folders). Each aged id is
			// still listed through this account before
			// its folder deletes (fail-closed unchanged);
			// the fresh remainder keeps one batch call.
			fresh, aged := cache.splitAgedFinal(es.svc, folderIDs[i:j])
			if len(fresh) > 0 {
				jobs = append(jobs, job{es: es, chunk: fresh, preFiltered: true})
			}
			for _, id := range aged {
				jobs = append(jobs, job{es: es, chunk: []string{id}, preFiltered: true})
			}
		}
	}
	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	var mu sync.Mutex
	var outside string
	var firstErr error
	marked := map[string]bool{} // email|class
	probed := map[string]bool{}
	definitiveFailed := map[string]bool{}
	skipJob := func(email string) bool {
		mu.Lock()
		defer mu.Unlock()
		if definitiveFailed[email] {
			return true
		}
		// Both verdicts known: only unprobed accounts
		// still run, for their health mark.
		return outside != "" && firstErr != nil && probed[email]
	}
	markProbed := func(email string) {
		mu.Lock()
		probed[email] = true
		mu.Unlock()
	}
	workers := deleteParallelism
	if workers > len(jobs) {
		workers = len(jobs)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(nextIdx.Add(1) - 1)
				if i >= len(jobs) {
					return
				}
				jb := jobs[i]
				if ctx.Err() != nil {
					// Round 39 low: short-circuit the job
					// loop on an expired ctx instead of
					// walking every remaining job into a
					// doomed Drive call.
					mu.Lock()
					if firstErr == nil {
						firstErr = &enumError{stamp: jb.es.stamp, err: ctx.Err()}
					}
					mu.Unlock()
					return
				}
				if skipJob(jb.es.stamp.Email) {
					continue
				}
				var chunk []string
				if jb.preFiltered {
					chunk = jb.chunk
				} else if final {
					chunk = cache.filterFinal(jb.es.svc, jb.chunk)
				} else {
					chunk = cache.filter(jb.es.svc, jb.chunk)
				}
				if len(chunk) == 0 {
					// Round 39 low: a fully-filtered chunk
					// made NO Drive call, so the account
					// was not probed -- marking it probed
					// let skipJob suppress its later real
					// jobs and an auth-dead account escaped
					// its health mark.
					continue // known cannot-see for every folder
				}
				var found string
				listParents := func(ids []string) error {
					resumeToken := ""
					return retryTransientDriveOpCapped(ctx, func() error {
						found = ""
						var lerr error
						resumeToken, lerr = listChildrenQueryPagesFrom(ctx, jb.es.svc,
							parentsOrQuery(ids),
							"nextPageToken, files(id, parents)",
							listingBudget(), resumeToken,
							func(children []*gdrive.File) error {
								for _, f := range children {
									if f != nil && f.Id != "" && !allowed[f.Id] {
										found = f.Id
										return errOutsideChild
									}
								}
								return nil
							})
						return lerr
					}, 5*time.Second)
				}
				err := listParents(chunk)
				if err == nil || errors.Is(err, errOutsideChild) {
					// Batch query answered: this account can
					// see every named folder now (unmark
					// stale verdicts, round 39 M1).
					cache.noteBatchSuccess(jb.es.svc, chunk)
				}
				if isCannotSeeDriveError(err) && len(chunk) == 1 {
					cache.noteCannotSee(jb.es.svc, chunk[0])
				}
				if isCannotSeeDriveError(err) && len(chunk) > 1 {
					cache.noteFallback()
					// Round 36 H1: a batch query naming
					// one parent this account cannot
					// see may be refused whole. The
					// old code ignored that verdict
					// for the WHOLE chunk, so a hidden
					// child under a sibling parent in
					// the same chunk was never seen by
					// this account. Fall back to
					// per-folder listings (like
					// enumeration): cannot-see is then
					// judged folder by folder.
					err = nil
					var cannotSeeIDs, attemptedIDs []string
					for _, id := range chunk {
						if ctx.Err() != nil {
							err = ctx.Err()
							break
						}
						attemptedIDs = append(attemptedIDs, id)
						ferr := listParents([]string{id})
						if ferr == nil || errors.Is(ferr, errOutsideChild) {
							if errors.Is(ferr, errOutsideChild) {
								err = ferr
								break
							}
							continue
						}
						if isCannotSeeDriveError(ferr) {
							cannotSeeIDs = append(cannotSeeIDs, id)
							continue
						}
						attemptedIDs = attemptedIDs[:len(attemptedIDs)-1]
						err = ferr
						break
					}
					cache.noteFallbackResult(jb.es.svc, attemptedIDs, cannotSeeIDs)
				}
				markProbed(jb.es.stamp.Email)
				if errors.Is(err, errOutsideChild) {
					mu.Lock()
					if outside == "" {
						outside = found
					}
					mu.Unlock()
					continue
				}
				if err == nil || isCannotSeeDriveError(err) ||
					errors.Is(err, errCannotSeeChunk) {
					continue
				}
				// Auth (H2), quota/daily-limit 403
				// (round 36 H3: not cannot-see, not
				// retried), transient after capped
				// retry, or budget overflow: fail
				// closed, attributed to this account.
				// Health-mark this account now, per error
				// class (round 38 low): a transient first
				// error must not suppress the auth/quota
				// mark from a later chunk.
				class := "other"
				if isAuthDriveError(err) {
					class = "auth"
				} else if drive.IsQuotaLimitFailure(err) {
					class = "quota"
				}
				mu.Lock()
				needMark := !marked[jb.es.stamp.Email+"|"+class]
				marked[jb.es.stamp.Email+"|"+class] = true
				if class != "other" {
					definitiveFailed[jb.es.stamp.Email] = true
				}
				if firstErr == nil {
					firstErr = &enumError{stamp: jb.es.stamp, err: err}
				}
				mu.Unlock()
				if needMark {
					handleDeleteDriveError(pool, jb.es.stamp, err)
				}
				continue
			}
		}()
	}
	wg.Wait()
	// Both verdicts may be present (round 36 low):
	// callers must handle the error (health mark, fail
	// closed) before the outside child.
	return outside, firstErr
}

// isTransientDriveError reports whether a Drive failure is
// worth retrying / answering retryable (round 13 M3/M5): 408,
// 429, 5xx, rate-limit 403s, and non-Google transport errors.
// A definitive 4xx (403 permission, 404, 400) is not transient.
func isTransientDriveError(err error) bool {
	if err == nil {
		return false
	}
	// Round 36 low: internal sentinel verdicts are not
	// transport failures. They previously fell through to
	// the transport default below and were retried as
	// transient (errOutsideChild re-listed the chunk
	// three times in the cross-check).
	for _, sentinel := range []error{errOutsideChild,
		errCannotSeeChunk, errTooManyDescendants,
		errDeleteConflict, errDeleteUploadConflict} {
		if errors.Is(err, sentinel) {
			return false
		}
	}
	var gerr *googleapi.Error
	if errors.As(err, &gerr) && gerr.Code != 0 {
		switch {
		case gerr.Code == http.StatusRequestTimeout,
			gerr.Code == http.StatusTooManyRequests,
			gerr.Code >= 500:
			return true
		case gerr.Code == http.StatusForbidden:
			for _, e := range gerr.Errors {
				if e.Reason == "rateLimitExceeded" ||
					e.Reason == "userRateLimitExceeded" {
					return true
				}
			}
			return false
		default:
			return false
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	return true // transport-level failure: no verdict from Google
}

// deleteRetryBackoff is the first retry delay for transient
// Drive failures during folder delete; it doubles per attempt
// with jitter, and a Retry-After header overrides it (capped).
// A var so tests can shrink it.
var deleteRetryBackoff = 250 * time.Millisecond

// retryAfterDelay extracts a Retry-After hint (delta-seconds
// form Drive uses) from a googleapi error, capped at 30s so a
// hostile/buggy header cannot park a delete worker; the
// overall delete deadline bounds it further.
func retryAfterDelay(err error) time.Duration {
	var gerr *googleapi.Error
	if !errors.As(err, &gerr) || gerr.Header == nil {
		return 0
	}
	secs, perr := strconv.Atoi(strings.TrimSpace(gerr.Header.Get("Retry-After")))
	if perr != nil || secs <= 0 {
		return 0
	}
	if secs > 30 {
		secs = 30
	}
	return time.Duration(secs) * time.Second
}

// isAuthDriveError reports a definitive grant-auth failure
// (round 35 H2): 401, auth-403 reasons, invalid_grant. Such
// an error must NEVER be treated as "this account cannot
// see the folder" in enumeration / empty-check /
// cross-check: the account might see (and own) exactly the
// hidden children those checks exist to find. Callers fail
// closed and HandleAuthError marks the account health.
// A pure per-file permission refusal (404, plain 403,
// insufficientFilePermissions) is the cannot-see case.
func isAuthDriveError(err error) bool {
	return drive.IsAuthFailure(err)
}

// isCannotSeeDriveError reports the definitive per-file
// visibility refusal that union listings may ignore when
// another account answered. Round 36 H3: the 403 side is
// a NARROW whitelist. The old "any non-auth 403" rule
// classified quotaExceeded / dailyLimitExceeded /
// storageQuotaExceeded / sharingRateLimitExceeded as
// cannot-see, so a quota-limited account was silently
// ignored in enumeration / empty-check / cross-check and
// its hidden children orphaned under a success claim.
// Those reasons (and any other unlisted reason) now fail
// closed, without blind retry (they are not transient
// either). Whitelisted: 404, a plain 403 with no reason,
// and the per-file visibility reasons below.
func isCannotSeeDriveError(err error) bool {
	if err == nil || isAuthDriveError(err) || isTransientDriveError(err) {
		return false
	}
	var gerr *googleapi.Error
	if !errors.As(err, &gerr) {
		return false
	}
	if gerr.Code == http.StatusNotFound {
		return true
	}
	if gerr.Code != http.StatusForbidden {
		return false
	}
	for _, e := range gerr.Errors {
		switch e.Reason {
		case "insufficientFilePermissions",
			"appNotAuthorizedToFile",
			"teamDriveMembershipRequired":
		default:
			return false
		}
	}
	return true
}

// handleDeleteDriveError attributes a delete-path Drive
// failure to the account that produced it: auth failures
// mark reconnect/health (HandleAuthError) and quota /
// daily-limit 403s mark health error + invalidate the
// cached quota row (round 36 H3), so a quota-limited
// account is visible in the panel instead of silently
// ignored. Per-file cannot-see marks nothing.
func handleDeleteDriveError(pool *drive.Pool, stamp drive.HealthStamp, err error) {
	pool.HandleAuthError(stamp, err)
	pool.HandleQuotaLimitError(stamp, err)
}

// isSystemicDriveError reports failures that will hit every
// remaining node the same way (round 14 M3): transient
// 429/5xx/transport plus auth death (401, auth 403s). The
// delete circuit breaker counts consecutive systemic failures;
// a definitive per-item 4xx (permission on one file) does not
// trip it.
func isSystemicDriveError(err error) bool {
	if err == nil {
		return false
	}
	if isTransientDriveError(err) {
		return true
	}
	var gerr *googleapi.Error
	if errors.As(err, &gerr) {
		if gerr.Code == http.StatusUnauthorized {
			return true
		}
		if gerr.Code == http.StatusForbidden {
			for _, e := range gerr.Errors {
				// insufficientFilePermissions stays
				// systemic FOR THE BREAKER: a streak of
				// them means this account cannot delete
				// this tree at all. (For visibility
				// checks it is per-file cannot-see --
				// see isAuthDriveError, round 35 H2.)
				switch e.Reason {
				case "authError", "insufficientPermissions",
					"insufficientFilePermissions", "domainPolicy":
					return true
				}
			}
		}
	}
	return false
}

// retryTransientDriveOp runs op up to 3 times while it fails
// transiently (round 13 M5): at delete parallelism 32 a brief
// 429/5xx from Google must not fail a whole level (and strand
// the tree for a manual retry) when a short backoff clears it.
// Round 14 M3: backoff carries full jitter (32 workers retrying
// in lockstep re-trigger the rate limit together) and honors
// Retry-After. Definitive errors return immediately; the
// overall delete deadline (ctx) bounds the total.
func retryTransientDriveOp(ctx context.Context, op func() error) error {
	return retryTransientDriveOpCapped(ctx, op, 0)
}

// retryTransientDriveOpCapped is retryTransientDriveOp
// with a cap on each retry wait (round 35 low): the
// all-account cross-check must not park the delete for
// 2x30s of Retry-After on a 429 -- it fails closed
// (folder kept, honest partial) after a short retry
// instead. maxWait<=0 means the uncapped default.
func retryTransientDriveOpCapped(ctx context.Context, op func() error, maxWait time.Duration) error {
	backoff := deleteRetryBackoff
	for attempt := 0; ; attempt++ {
		err := op()
		if err == nil || attempt >= 2 || !isTransientDriveError(err) || ctx.Err() != nil {
			return err
		}
		wait := backoff
		if ra := retryAfterDelay(err); ra > wait {
			wait = ra
		} else if wait > 0 {
			wait = wait/2 + time.Duration(rand.Int64N(int64(wait/2)+1))
		}
		if maxWait > 0 && wait > maxWait {
			wait = maxWait
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return err
		}
		backoff *= 2
	}
}

// verifyCanDelete proves via capabilities/canDelete that svc may
// permanently delete id (round 12 M4: unknown-owner items —
// shared-drive entries with no owner email — must not be deleted
// on assumption). Round 13 M3: (bool, error) separates a
// definitive cannot (canDelete=false, permission 403) from a
// transient failure (429/5xx/transport, auth, visibility 404):
// the latter returns an error so callers answer retryable
// 502 instead of a misleading "owned outside the pool" 403.
func verifyCanDelete(ctx context.Context, svc *gdrive.Service, id string) (bool, error) {
	callCtx, cancel := context.WithTimeout(ctx, driveCallTimeout)
	defer cancel()
	f, err := svc.Files.Get(id).
		Fields("capabilities(canDelete)").
		SupportsAllDrives(true).
		Context(callCtx).Do()
	if err != nil {
		var gerr *googleapi.Error
		if errors.As(err, &gerr) && gerr.Code == http.StatusForbidden &&
			!isTransientDriveError(err) {
			return false, nil // definitive permission refusal
		}
		return false, err
	}
	return f.Capabilities != nil && f.Capabilities.CanDelete, nil
}

// verifyCanDeleteMany proves canDelete for every unknown-owner
// id in parallel, bounded by deleteParallelism (round 13 M3:
// sequential proof of thousands of unknown-owner nodes burned
// the delete deadline before deleting anything). Stops at the
// first definitive cannot or transient error; the error form
// distinguishes them (see verifyCanDelete).
func verifyCanDeleteMany(ctx context.Context, svc *gdrive.Service, ids []string) (bool, error) {
	if len(ids) == 0 {
		return true, nil
	}
	proofCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	workers := deleteParallelism
	if workers > len(ids) {
		workers = len(ids)
	}
	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := true
	var firstErr error
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(nextIdx.Add(1) - 1)
				if i >= len(ids) {
					return
				}
				// ok is only meaningful when err is nil:
				// a transient proof failure is retryable,
				// a definitive cannot is allowed=false.
				var ok bool
				err := retryTransientDriveOp(proofCtx, func() error {
					var verr error
					ok, verr = verifyCanDelete(proofCtx, svc, ids[i])
					return verr
				})
				if err != nil && ctx.Err() == nil && proofCtx.Err() != nil {
					// Cancelled by a sibling's definitive/
					// transient verdict: not a verdict itself,
					// must not mask it as a retryable error.
					return
				}
				if err != nil || !ok {
					mu.Lock()
					if err != nil && firstErr == nil {
						firstErr = err
					}
					if err == nil {
						allowed = false
					}
					mu.Unlock()
					cancel()
					return
				}
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return false, firstErr
	}
	return allowed, nil
}

// fetchParents re-reads a node's parents fresh. gone=true
// means Drive already 404s it.
func fetchParents(ctx context.Context, svc *gdrive.Service, id string) (parents []string, gone bool, err error) {
	callCtx, cancel := context.WithTimeout(ctx, driveCallTimeout)
	defer cancel()
	f, err := svc.Files.Get(id).
		Fields("parents").
		SupportsAllDrives(true).
		Context(callCtx).Do()
	if err != nil {
		if driveErrorStatus(err) == http.StatusNotFound {
			return nil, true, nil
		}
		return nil, false, err
	}
	return f.Parents, false, nil
}

// nodeStillInTree re-reads a descendant's parents right before
// deleting it (round 12 H1 backstop): an item moved OUT of the
// deleting tree (external Drive UI, or a panel move that raced
// the registry check) must not be deleted from its new home.
// gone=true means Drive already 404s it (count as deleted).
func nodeStillInTree(ctx context.Context, svc *gdrive.Service, id string, treeFolders map[string]bool) (inTree, gone bool, err error) {
	parents, gone, err := fetchParents(ctx, svc, id)
	if err != nil || gone {
		return false, gone, err
	}
	for _, parent := range parents {
		if treeFolders[parent] {
			return true, false, nil
		}
	}
	return false, false, nil
}

// verifyFolderChains re-verifies, BEFORE any file is deleted,
// that every enumerated folder still reaches the top folder
// through fresh parent links (round 14 H1). nodeStillInTree
// alone only checks a file's DIRECT parent against the static
// enumerated set: a subfolder moved out of the tree after
// enumeration (Drive UI / collaborator) left its files'
// parents pointing at the moved subfolder, so they were
// permanently deleted from their new home while the subfolder
// itself was skipped. Here each folder's fresh parents are
// fetched in parallel (bounded, transient-retried) and a
// folder counts as in-tree only if a fresh parent chain
// reaches topID through other enumerated folders. A moved-out
// (or already-gone) folder's whole subtree is skipped by the
// caller. An unverifiable folder (Drive error after retries)
// aborts the delete before anything is removed — fail closed.
func verifyFolderChains(ctx context.Context, pool *drive.Pool, topID string, folders []deleteNode, unionSvcs []enumService, svcFor func(deleteNode) (*gdrive.Service, drive.HealthStamp)) (map[string]bool, error) {
	return verifyFolderChainsCache(ctx, pool, topID, folders, unionSvcs, svcFor, nil)
}

// verifyFolderChainsCache shares the delete operation's
// cannot-see cache (round 37 H1): parents an account
// proved it cannot see are filtered out of that
// account's batch queries on every reverify round
// instead of re-triggering the per-folder fallback.
func verifyFolderChainsCache(ctx context.Context, pool *drive.Pool, topID string, folders []deleteNode, unionSvcs []enumService, svcFor func(deleteNode) (*gdrive.Service, drive.HealthStamp), cache *cannotSeeCache) (map[string]bool, error) {
	inTree := make(map[string]bool, len(folders))
	if len(folders) == 0 {
		return inTree, nil
	}
	folderSet := make(map[string]bool, len(folders))
	for _, n := range folders {
		folderSet[n.id] = true
	}
	// Batch observation (round 35 H3): list children of
	// [top + every folder] in OR-parents chunks through
	// the union services (top + every distinct owner in
	// the tree, so a folder is observed by at least its
	// owner's listing). One GET per folder cost ~78s on a
	// 10000-folder tree at 250ms/call; chunked listings
	// cost ~4s. A folder never observed as a child of the
	// top/another enumerated folder is out of tree (moved
	// out or gone): its subtree is skipped, preserved.
	parentIDs := make([]string, 0, len(folders)+1)
	parentIDs = append(parentIDs, topID)
	for _, n := range folders {
		parentIDs = append(parentIDs, n.id)
	}
	type job struct {
		es    enumService
		chunk []string
	}
	var jobs []job
	for i := 0; i < len(parentIDs); i += enumChunkFolders {
		j := i + enumChunkFolders
		if j > len(parentIDs) {
			j = len(parentIDs)
		}
		for _, es := range unionSvcs {
			jobs = append(jobs, job{es: es, chunk: parentIDs[i:j]})
		}
	}
	observed := make(map[string]map[string]bool, len(folders))
	// listedBy records which parents each service
	// successfully listed (round 36 medium): a folder
	// unobserved after its OWNER listed its parent is
	// definitively out of tree; a folder whose owner
	// could not list the parent gets a targeted
	// parent fetch instead of the old all-or-nothing
	// per-folder fallback for every folder.
	listedBy := make(map[*gdrive.Service]map[string]bool)
	var mu sync.Mutex
	var firstErr error
	// Round 38 low: no sibling cancel on first error --
	// it left other union accounts unprobed and
	// unmarked. Jobs skip accounts already definitively
	// failed, and once an error verdict exists only
	// unprobed accounts still run (health mark); the
	// in-tree map is discarded on error anyway.
	probed := map[string]bool{}
	definitiveFailed := map[string]bool{}
	skipJob := func(email string) bool {
		mu.Lock()
		defer mu.Unlock()
		return definitiveFailed[email] ||
			(firstErr != nil && probed[email])
	}
	markProbed := func(email string) {
		mu.Lock()
		probed[email] = true
		mu.Unlock()
	}
	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	workers := deleteParallelism
	if workers > len(jobs) {
		workers = len(jobs)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(nextIdx.Add(1) - 1)
				if i >= len(jobs) {
					return
				}
				jb := jobs[i]
				if ctx.Err() != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = ctx.Err()
					}
					mu.Unlock()
					return
				}
				if skipJob(jb.es.stamp.Email) {
					continue
				}
				chunk := cache.filter(jb.es.svc, jb.chunk)
				if len(chunk) == 0 {
					// Fully filtered: no Drive call, NOT
					// probed (round 39 low, see cross-check).
					continue // known cannot-see for every parent
				}
				listChunk := func(ids []string) error {
					resumeToken := ""
					return retryTransientDriveOp(ctx, func() error {
						var lerr error
						resumeToken, lerr = listChildrenQueryPagesFrom(ctx, jb.es.svc,
							parentsOrQuery(ids),
							"nextPageToken, files(id, parents)",
							listingBudget(), resumeToken,
							func(children []*gdrive.File) error {
								mu.Lock()
								for _, f := range children {
									if f == nil || !folderSet[f.Id] {
										continue
									}
									set := observed[f.Id]
									if set == nil {
										set = map[string]bool{}
										observed[f.Id] = set
									}
									for _, parent := range f.Parents {
										set[parent] = true
									}
								}
								mu.Unlock()
								return nil
							})
						return lerr
					})
				}
				markListed := func(ids []string) {
					mu.Lock()
					set := listedBy[jb.es.svc]
					if set == nil {
						set = map[string]bool{}
						listedBy[jb.es.svc] = set
					}
					for _, id := range ids {
						set[id] = true
					}
					mu.Unlock()
				}
				err := listChunk(chunk)
				markProbed(jb.es.stamp.Email)
				if err == nil {
					cache.noteBatchSuccess(jb.es.svc, chunk)
					markListed(chunk)
					continue
				}
				if isCannotSeeDriveError(err) && len(chunk) > 1 {
					cache.noteFallback()
					// Round 36 medium: a batch query naming
					// a parent this account cannot see may
					// be refused whole. Fall back per
					// folder for THIS chunk only -- the old
					// code discarded the whole batch verdict
					// and re-fetched every folder's parents
					// one GET at a time, every reverify
					// round, for one cannot-see parent.
					err = nil
					var cannotSeeIDs, attemptedIDs []string
					for _, id := range chunk {
						if ctx.Err() != nil {
							err = ctx.Err()
							break
						}
						attemptedIDs = append(attemptedIDs, id)
						ferr := listChunk([]string{id})
						if ferr == nil {
							markListed([]string{id})
							continue
						}
						if isCannotSeeDriveError(ferr) {
							cannotSeeIDs = append(cannotSeeIDs, id)
							continue
						}
						attemptedIDs = attemptedIDs[:len(attemptedIDs)-1]
						err = ferr
						break
					}
					cache.noteFallbackResult(jb.es.svc, attemptedIDs, cannotSeeIDs)
					if err == nil {
						continue
					}
				} else if isCannotSeeDriveError(err) {
					for _, id := range chunk {
						cache.noteCannotSee(jb.es.svc, id)
					}
					continue // single parent: not listed by this svc
				}
				// Auth (round 35 H2) / quota (round 36
				// H3) / transient / budget: unverifiable
				// chain, fail closed before anything is
				// deleted. Health-mark this account; other
				// unprobed accounts still get their turn.
				handleDeleteDriveError(pool, jb.es.stamp, err)
				mu.Lock()
				if isAuthDriveError(err) || drive.IsQuotaLimitFailure(err) {
					definitiveFailed[jb.es.stamp.Email] = true
				}
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				continue
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	// Targeted fallback (round 36 medium): only folders
	// never observed whose owner service did not list
	// their enumerated parent need a direct parent
	// fetch; every other unobserved folder is
	// definitively moved out or gone.
	var targeted []deleteNode
	for _, n := range folders {
		if len(observed[n.id]) > 0 {
			continue
		}
		svc, _ := svcFor(n)
		// Definitively out only when the owner listed
		// EVERY observed parent and the folder appeared
		// under none (round 42 M2): listing one parent
		// of a multi-parent folder proves nothing about
		// the others.
		listedAll := true
		for _, parent := range n.allParents() {
			if !listedBy[svc][parent] {
				listedAll = false
				break
			}
		}
		if listedAll {
			continue
		}
		targeted = append(targeted, n)
	}
	if len(targeted) > 0 {
		parentsByID, ferr := fetchFolderParentsCache(ctx, pool, targeted, svcFor, cache)
		if ferr != nil {
			return nil, ferr
		}
		for id, parents := range parentsByID {
			set := map[string]bool{}
			for _, parent := range parents {
				set[parent] = true
			}
			observed[id] = set
		}
	}
	// Reachability from the top over observed parent
	// links, computed as a reverse BFS (round 37 low).
	// The old memoized DFS poisoned cycle members: in a
	// multi-parent cycle A<->B where A also parents to
	// the top, visiting B first (map order!) memoized
	// B=false via the visiting-A shortcut before A
	// proved true, nondeterministically dropping B's
	// subtree. BFS from the top is order-independent:
	// a folder is in-tree iff a chain of observed
	// parents reaches the top, cycles included.
	childrenOf := make(map[string][]string, len(folders)+1)
	for _, n := range folders {
		for parent := range observed[n.id] {
			if parent == topID || folderSet[parent] {
				childrenOf[parent] = append(childrenOf[parent], n.id)
			}
		}
	}
	queue := []string{topID}
	seen := map[string]bool{topID: true}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		for _, child := range childrenOf[cur] {
			if seen[child] {
				continue
			}
			seen[child] = true
			inTree[child] = true
			queue = append(queue, child)
		}
	}
	for _, n := range folders {
		if _, ok := inTree[n.id]; !ok {
			inTree[n.id] = false
		}
	}
	return inTree, nil
}

// fetchFolderParents fetches fresh parents for a
// targeted subset of folders in parallel (round 36
// medium, replacing the all-or-nothing per-folder
// chain fallback). Gone folders are absent from the
// result; an unverifiable folder is an error (fail
// closed, attributed to its owner's stamp).
func fetchFolderParents(ctx context.Context, pool *drive.Pool, folders []deleteNode, svcFor func(deleteNode) (*gdrive.Service, drive.HealthStamp)) (map[string][]string, error) {
	return fetchFolderParentsCache(ctx, pool, folders, svcFor, nil)
}

func fetchFolderParentsCache(ctx context.Context, pool *drive.Pool, folders []deleteNode, svcFor func(deleteNode) (*gdrive.Service, drive.HealthStamp), cache *cannotSeeCache) (map[string][]string, error) {
	out := make(map[string][]string, len(folders))
	// Round 38 low: same health-mark rule as chain
	// verify -- no sibling cancel leaving owners
	// unprobed/unmarked; after an error verdict only
	// unprobed owners still fetch.
	probed := map[string]bool{}
	definitiveFailed := map[string]bool{}
	workers := deleteParallelism
	if workers > len(folders) {
		workers = len(folders)
	}
	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(nextIdx.Add(1) - 1)
				if i >= len(folders) {
					return
				}
				if ctx.Err() != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = ctx.Err()
					}
					mu.Unlock()
					return
				}
				n := folders[i]
				svc, stamp := svcFor(n)
				mu.Lock()
				skip := definitiveFailed[stamp.Email] ||
					(firstErr != nil && probed[stamp.Email])
				mu.Unlock()
				if skip {
					continue
				}
				var parents []string
				var gone bool
				err := retryTransientDriveOp(ctx, func() error {
					var verr error
					parents, gone, verr = fetchParents(ctx, svc, n.id)
					return verr
				})
				mu.Lock()
				probed[stamp.Email] = true
				mu.Unlock()
				if err != nil {
					handleDeleteDriveError(pool, stamp, err)
					mu.Lock()
					if isAuthDriveError(err) || drive.IsQuotaLimitFailure(err) {
						definitiveFailed[stamp.Email] = true
					}
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					continue
				}
				if !gone {
					// Owner fetched it fresh: seeable now,
					// unmark any stale verdict (round 39 M1).
					cache.noteBatchSuccess(svc, []string{n.id})
					mu.Lock()
					out[n.id] = parents
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// deleteFolderTree permanently deletes a folder and all descendants,
// each via its owner account's service. Scheduling (round 13 M5):
// files at every depth delete first in one parallel pool (a file
// has no descendants to orphan), then folders deepest-level-first
// with a level barrier — a folder is never deleted while a child
// delete failed, so cross-owner files are never orphaned out of
// the archive (round 11 H1 level-stop, preserved for folders; any
// file failure gates the whole folder phase). Partial failures
// are reported honestly and the remaining tree stays reachable
// for retry.
// parentChainReachesRoot walks parents upward (bounded)
// looking for the archive root (round 34).
func parentChainReachesRoot(ctx context.Context, cfg *config.Config, svc *gdrive.Service, parents []string) (bool, error) {
	root := cfg.RootFolderID()
	if len(parents) == 0 {
		// Round 35 low: an empty parent chain proves
		// nothing (the folder may sit in the archive
		// with parents Drive did not report); uncertain,
		// never a certain "outside" that 409s a folder
		// that never left.
		return false, errors.New("empty parent chain")
	}
	seen := map[string]bool{}
	frontier := parents
	// Round 37 M1: cap TOTAL expanded nodes, not just
	// depth -- a multi-parent frontier can double per
	// level, and each node costs a sequential fetch
	// with retries, so depth alone bounded nothing.
	// Past the cap the verdict is uncertain (error),
	// never a certain outside. The caller's overall
	// ctx bounds the wall time regardless.
	const parentChainMaxNodes = 256
	for depth := 0; depth < 32 && len(frontier) > 0; depth++ {
		var next []string
		for _, id := range frontier {
			if id == root {
				return true, nil
			}
			if seen[id] {
				continue
			}
			if len(seen) >= parentChainMaxNodes {
				return false, errors.New("parent chain too wide to verify")
			}
			seen[id] = true
			var ups []string
			var gone bool
			err := retryTransientDriveOp(ctx, func() error {
				var verr error
				ups, gone, verr = fetchParents(ctx, svc, id)
				return verr
			})
			if err != nil {
				return false, err
			}
			if !gone {
				next = append(next, ups...)
			}
		}
		frontier = next
	}
	if len(frontier) > 0 {
		// Depth cap with chain unexplored: uncertain.
		return false, errors.New("parent chain too deep to verify")
	}
	return false, nil
}

func deleteFolderTree(cfg *config.Config, pool *drive.Pool, w http.ResponseWriter, r *http.Request, folderID string, found *drive.Found) {
	deleteFolderTreeDeadline(cfg, pool, w, r, folderID, found,
		time.Now().Add(deleteOverallTimeout))
}

// deleteTooLargeVerdict classifies a delete failure as
// too-large (413) vs transient (502) (round 38 low):
// only expiry of the OVERALL ctx with proven per-folder
// fallback is a too-large verdict. The old
// errors.Is(err, context.DeadlineExceeded) also matched
// a single Drive call's per-call timeout, answering 413
// (delete some contents first) for a transient stall.
func deleteTooLargeVerdict(ctx context.Context, cache *cannotSeeCache) bool {
	return cache.fallbackTriggered() &&
		errors.Is(ctx.Err(), context.DeadlineExceeded)
}

// deleteFailureStatus classifies a delete failure as
// too-large (413) vs transient (502) from the OVERALL
// ctx alone (round 39 low): every failure surface --
// pre-claim proofs, enumeration, pre-checks, partials,
// the top-final cross-check and the top delete -- uses
// this one rule, instead of some paths hardcoding 502
// (or a raw Drive status) for an overall expiry with
// proven fallback / depth dominance that an identical
// retry would reproduce exactly.
func deleteFailureStatus(ctx context.Context, cache *cannotSeeCache, est deletePhaseEstimate) int {
	if deleteTooLargeVerdict(ctx, cache) ||
		(est.tooDeep() && errors.Is(ctx.Err(), context.DeadlineExceeded)) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadGateway
}

// tooLargeMessage is the honest 413 detail: depth-
// dominated trees say so (round 38 M4), because deleting
// a shallow slice does not help a chain the way it
// helps a wide tree -- a deep subfolder must go first.
func tooLargeMessage(est deletePhaseEstimate) string {
	if est.tooDeep() {
		return "This folder is too deeply nested to delete at once within the time limit. Delete a deep subfolder first, then try again."
	}
	return "This folder is too large to delete at once within the time limit. Delete some contents first, then try again."
}

// handleEnumErrorMarks health-marks every account an
// enumeration/cross-check error carries (round 38 low),
// not only the first/fatal stamp.
func handleEnumErrorMarks(pool *drive.Pool, fallback drive.HealthStamp, err error) {
	var ee *enumError
	if errors.As(err, &ee) {
		handleDeleteDriveError(pool, ee.stamp, ee.err)
		for _, also := range ee.also {
			handleDeleteDriveError(pool, also.stamp, also.err)
		}
		return
	}
	handleDeleteDriveError(pool, fallback, err)
}

// deleteFolderTreeDeadline is deleteFolderTree with the
// overall deadline anchored by the caller at DeleteFile
// handler entry (round 37 M1), so owner lookup, ancestry
// and registry checks before this point already count
// against the 28-minute cap, and every proof below --
// pre-claim included -- runs inside it.
func deleteFolderTreeDeadline(cfg *config.Config, pool *drive.Pool, w http.ResponseWriter, r *http.Request, folderID string, found *drive.Found, overallDeadline time.Time) {
	// Pre-claim proofs run on a ctx bound by the overall
	// deadline (and client disconnect, as before);
	// after the claim the operation detaches from the
	// client but never from the deadline.
	proofCtx, proofCancel := context.WithDeadline(r.Context(), overallDeadline)
	defer proofCancel()
	cache := newCannotSeeCache()
	// M3: resolve the TOP folder's owner up front. A folder owned
	// outside the pool must be refused before its pooled contents
	// are deleted around it.
	topSvc, topStamp, topEmail := found.Service, found.Stamp, found.Email
	topOwnerKnown := false
	if found.File != nil {
		for _, o := range found.File.Owners {
			if o == nil {
				continue
			}
			owner := normalizeEmailFast(o.EmailAddress)
			if owner == "" {
				continue
			}
			svc, stamp := pool.ClientByEmailStamped(owner)
			if svc == nil {
				writeErr(w, http.StatusForbidden, "This folder is owned by an account outside the storage pool, so it cannot be deleted here.")
				return
			}
			topSvc, topStamp, topEmail = svc, stamp, owner
			topOwnerKnown = true
			break
		}
	}
	if !topOwnerKnown {
		// Round 12 M4 / round 13 M3: owner unknown (shared-drive
		// entry, no owner email). A definitive cannot refuses
		// BEFORE contents are touched; a transient proof failure
		// (429/5xx) is a retryable 502, never a foreign-owner 403.
		var canDelete bool
		proofErr := retryTransientDriveOp(proofCtx, func() error {
			var verr error
			canDelete, verr = verifyCanDelete(proofCtx, topSvc, folderID)
			return verr
		})
		if proofErr != nil {
			handleDeleteDriveError(pool, topStamp, proofErr)
			log.Printf("Folder delete: canDelete proof for %s failed transiently: %s", logRef(folderID), logErrStatus(proofErr))
			if deleteFailureStatus(proofCtx, cache, deletePhaseEstimate{}) == http.StatusRequestEntityTooLarge {
				writeErr(w, http.StatusRequestEntityTooLarge, tooLargeMessage(deletePhaseEstimate{}))
				return
			}
			w.Header().Set("Retry-After", retryAfterHeader(5))
			writeErr(w, http.StatusBadGateway, "Storage is temporarily unavailable. Try again shortly.")
			return
		}
		if !canDelete {
			writeErr(w, http.StatusForbidden, "This folder is owned by an account outside the storage pool, so it cannot be deleted here.")
			return
		}
	}
	// Capture the top folder's parents before claiming (round
	// 14 H1): if the top folder itself is moved out of its
	// parent during enumeration/delete, its contents must not
	// be deleted from the new home. Round 33 HIGH: when the
	// parents cannot be obtained at all (fetch error, or an
	// empty parent list for a folder the ancestry verdict
	// just proved sits inside the archive), the in-place
	// check would be silently disabled for the whole delete
	// — abort 502 BEFORE claiming instead of deleting a
	// tree whose top move-out cannot be detected. A top
	// already gone is a plain 404: nothing was deleted.
	// Round 34 low: always fetch the snapshot fresh. The
	// found.File parents can be a stale cached snapshot from
	// before a legitimate move within the archive, and
	// comparing fresh parents against it produced a false
	// "moved out" 409 for a folder that never left.
	var topParents []string
	{
		var parents []string
		var gone bool
		perr := retryTransientDriveOp(proofCtx, func() error {
			var verr error
			parents, gone, verr = fetchParents(proofCtx, topSvc, folderID)
			return verr
		})
		if perr != nil {
			handleDeleteDriveError(pool, topStamp, perr)
			log.Printf("Folder delete: top parents fetch for %s failed: %s; nothing deleted", logRef(folderID), logErrStatus(perr))
			if deleteFailureStatus(proofCtx, cache, deletePhaseEstimate{}) == http.StatusRequestEntityTooLarge {
				writeErr(w, http.StatusRequestEntityTooLarge, tooLargeMessage(deletePhaseEstimate{}))
				return
			}
			w.Header().Set("Retry-After", retryAfterHeader(5))
			writeErr(w, http.StatusBadGateway, "Storage is temporarily unavailable. Try again shortly.")
			return
		}
		if gone {
			writeErr(w, http.StatusNotFound, "File not found in the storage pool.")
			return
		}
		topParents = parents
	}
	if len(topParents) == 0 {
		// Round 35 low: check emptiness BEFORE the
		// disjoint-parents comparison -- an empty fresh
		// parent list previously read as "moved out"
		// (409) instead of unverifiable (502).
		log.Printf("Folder delete: top folder %s reports no parents; refusing to delete without a move-out check", logRef(folderID))
		w.Header().Set("Retry-After", retryAfterHeader(5))
		writeErr(w, http.StatusBadGateway, "Storage is temporarily unavailable. Try again shortly.")
		return
	}
	// If the fresh parents are disjoint from the verdict
	// snapshot, the top moved since the ancestry verdict:
	// accept only when the new parent chain still reaches
	// the archive root (legitimate in-archive move -- the
	// old snapshot comparison false-409ed it); otherwise it
	// left the archive and nothing may be deleted.
	if found.File != nil && len(found.File.Parents) > 0 {
		overlap := false
		for _, parent := range topParents {
			for _, orig := range found.File.Parents {
				if parent == orig {
					overlap = true
				}
			}
		}
		if !overlap {
			inArchive, werr := parentChainReachesRoot(proofCtx, cfg, topSvc, topParents)
			if werr != nil {
				handleDeleteDriveError(pool, topStamp, werr)
				if deleteFailureStatus(proofCtx, cache, deletePhaseEstimate{}) == http.StatusRequestEntityTooLarge {
					writeErr(w, http.StatusRequestEntityTooLarge, tooLargeMessage(deletePhaseEstimate{}))
					return
				}
				w.Header().Set("Retry-After", retryAfterHeader(5))
				writeErr(w, http.StatusBadGateway, "Storage is temporarily unavailable. Try again shortly.")
				return
			}
			if !inArchive {
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail":  "The folder was moved during the delete, so its remaining contents were kept in the new location.",
					"deleted": 0,
					"failed":  1,
					"skipped": 0,
				})
				return
			}
		}
	}
	topStillInPlace := func(ctx context.Context) (inPlace, gone bool, err error) {
		var parents []string
		err = retryTransientDriveOp(ctx, func() error {
			var verr error
			parents, gone, verr = fetchParents(ctx, topSvc, folderID)
			return verr
		})
		if err != nil || gone {
			return false, gone, err
		}
		for _, parent := range parents {
			for _, orig := range topParents {
				if parent == orig {
					return true, false, nil
				}
			}
		}
		if len(parents) == 0 {
			return false, false, errors.New("top folder reports no parents")
		}
		// Round 35 low: a legitimate move WITHIN the
		// archive during the delete is not a move-out:
		// if the new parent chain still reaches the
		// archive root, adopt the new parents as the
		// snapshot and continue instead of false-409ing
		// a folder that never left.
		inArchive, werr := parentChainReachesRoot(ctx, cfg, topSvc, parents)
		if werr != nil {
			return false, false, werr
		}
		if inArchive {
			topParents = parents
			return true, false, nil
		}
		return false, false, nil
	}
	// Round 35 quota: snapshot every pooled account's
	// cached quota row BEFORE deleting anything. Credit
	// at the end applies only against these exact rows; a
	// probe stored mid-delete (usage already reflecting
	// part of the delete) invalidates instead of
	// double-counting the freed bytes.
	quotaSnaps := map[string]drive.QuotaDeleteSnapshot{}
	for _, email := range pool.Emails() {
		quotaSnaps[email] = pool.SnapshotQuotaForDelete(email)
	}
	token := nextDeleteToken()
	uploadSnapshot, claimResult, claimErr := claimFolderDeleteTopCtx(proofCtx, folderID, token)
	if claimErr != nil {
		w.Header().Set("Retry-After", retryAfterHeader(5))
		writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
		return
	}
	if claimResult != claimOK {
		if claimResult == claimConflictUpload {
			writeErr(w, http.StatusConflict, "An upload into that folder is in progress. Try again shortly.")
		} else {
			writeErr(w, http.StatusConflict, "That folder is already being deleted.")
		}
		return
	}
	registered := []string{folderID}
	defer func() { releaseFolderDeleteToken(token, registered) }()

	// Enumeration shares the overall deadline (round 36
	// medium), and round 38 M1 the WHOLE delete phase
	// does too: the ctx created here is the phase ctx
	// from the start, never a shorter estimate-derived
	// deadline extended after the pre-checks.
	ctx, cancel := context.WithDeadline(context.WithoutCancel(r.Context()), overallDeadline)
	defer cancel()
	ctx, listCounter := withDeleteListCallCounter(ctx)
	enumStart := time.Now()
	nodes, err := enumerateDescendantsSvcCache(ctx, topSvc, folderID, func(ids []string) error {
		claimed, result, cerr := claimFolderDeleteBatchCtx(ctx, ids, token, uploadSnapshot)
		registered = append(registered, claimed...)
		if cerr != nil {
			return cerr
		}
		switch result {
		case claimOK:
			return nil
		case claimConflictUpload:
			return errDeleteUploadConflict
		default:
			return errDeleteConflict
		}
	}, func(id, owner string) []enumService {
		if id == folderID {
			// Round 35 medium: enumerate the TOP level
			// through every pooled account, so a top
			// child invisible to the top owner is
			// enumerated and deleted via its owner
			// instead of only blocking the delete at
			// the final cross-check.
			var svcs []enumService
			for _, email := range pool.Emails() {
				if svc, stamp := pool.ClientByEmailStamped(email); svc != nil {
					svcs = append(svcs, enumService{svc: svc, stamp: stamp})
				}
			}
			if len(svcs) == 0 {
				svcs = []enumService{{svc: topSvc, stamp: topStamp}}
			}
			return svcs
		}
		// Round 34: list a pooled-owner subfolder through
		// BOTH the top service and its owner's (union;
		// see enumerateDescendantsSvc).
		svcs := []enumService{{svc: topSvc, stamp: topStamp}}
		if owner != "" && owner != topEmail {
			if svc, stamp := pool.ClientByEmailStamped(owner); svc != nil {
				svcs = append(svcs, enumService{svc: svc, stamp: stamp})
			}
		}
		return svcs
	}, cache)
	enumElapsed := time.Since(enumStart)
	if err != nil {
		// Attribute auth errors to the accounts whose
		// listings actually failed (round 34 low, all
		// of them round 38), not blindly to the top owner.
		handleEnumErrorMarks(pool, topStamp, err)
		if errors.Is(err, errDeleteUploadConflict) {
			writeErr(w, http.StatusConflict, "An upload into part of this folder is in progress. Try again shortly.")
			return
		}
		if errors.Is(err, errDeleteConflict) {
			writeErr(w, http.StatusConflict, "Part of this folder is already being deleted. Try again shortly.")
			return
		}
		if errors.Is(err, errTooManyDescendants) {
			writeErr(w, http.StatusBadRequest, "Folder contains too many items to delete at once. Delete some contents first.")
			return
		}
		if errors.Is(err, errDeleteTooDeep) {
			writeErr(w, http.StatusRequestEntityTooLarge, "This folder is too deeply nested to delete at once within the time limit. Delete a deep subfolder first, then try again.")
			return
		}
		if deleteTooLargeVerdict(ctx, cache) {
			// Overall expiry with proven fallback is
			// not transient (round 37 H1, classification
			// round 38): an identical retry re-pays the
			// same fallback and expires identically.
			writeErr(w, http.StatusRequestEntityTooLarge, "This folder is too large to delete at once within the time limit. Delete some contents first, then try again.")
			return
		}
		log.Printf("Failed to enumerate folder %s for delete: %s", logRef(folderID), logErrStatus(err))
		writeErr(w, http.StatusBadGateway, "Failed to list the folder contents. Nothing was deleted.")
		return
	}
	enumTotal := len(nodes)
	// Resolve owner services up front (pooled owners only; a
	// foreign owner is judged after the moved-out filter below,
	// so a foreign-owned subtree that already left the tree
	// does not refuse the whole delete).
	services := map[string]*gdrive.Service{}
	stamps := map[string]drive.HealthStamp{}
	affected := map[string]bool{topEmail: true}
	for _, n := range nodes {
		if n.owner == "" {
			continue
		}
		if _, ok := services[n.owner]; ok {
			continue
		}
		if svc, stamp := pool.ClientByEmailStamped(n.owner); svc != nil {
			services[n.owner] = svc
			stamps[n.owner] = stamp
		}
	}
	svcFor := func(n deleteNode) (*gdrive.Service, drive.HealthStamp) {
		if n.owner != "" {
			if svc, ok := services[n.owner]; ok {
				return svc, stamps[n.owner]
			}
		}
		return topSvc, topStamp
	}
	// Union services for batch chain verification: top +
	// every distinct owner present in the tree.
	unionSvcs := []enumService{{svc: topSvc, stamp: topStamp}}
	for owner, svc := range services {
		if owner != topEmail {
			unionSvcs = append(unionSvcs, enumService{svc: svc, stamp: stamps[owner]})
		}
	}
	// Too-large pre-refusal from the estimate (round 37
	// H1, revised round 38 M1/M4): with the real union
	// size and max depth, scaled down by measured
	// enumeration latency. If the projection exceeds
	// the remaining overall budget AND the cost driver
	// is proven (per-folder fallback during enumeration,
	// or a depth-serial term that needs no fallback to
	// be real), refuse up front as too large -- before
	// deleting anything -- instead of expiring
	// mid-pre-check on every identical retry. Without
	// proven fallback the batch path may be far cheaper
	// than the worst case, so the delete proceeds under
	// the overall ctx and the post-pre-check projection
	// below makes the same call with facts.
	fileCount, folderCount, maxDepth, unknownOwners := 0, 0, 0, 0
	for _, n := range nodes {
		if n.isFolder {
			folderCount++
		} else {
			fileCount++
		}
		if n.owner == "" {
			unknownOwners++
		}
		if n.depth > maxDepth {
			maxDepth = n.depth
		}
	}
	// Round 40 M1: non-union accounts enumeration never
	// probed on subfolders. Their only probed folder is
	// the top (top-level union), so probedCount stays
	// far below folderCount; an account that somehow
	// listed the subfolders already keeps the measured
	// density in the estimator.
	crossUnprobed := 0
	var crossUnprobedSvcs []enumService
	// Round 41 M1: the same biased sample inside the
	// union. Enumeration lists a subfolder through
	// top+owner only, so a union account owning few
	// folders was probed on few folders, but verifyFirst
	// lists every folder through every union account.
	// Sum each union account's unprobed folder fraction;
	// the estimator prices that fraction at density 1
	// (or at its sampled equivalent, round 42 M1).
	verifyUnprobed := 0.0
	type unionUnprobedShare struct {
		es       enumService
		fraction float64
	}
	var unionUnprobedShares []unionUnprobedShare
	if folderCount > 1 {
		for _, es := range unionSvcs {
			probed := cache.probedCount(es.svc)
			if probed > folderCount {
				probed = folderCount
			}
			fraction := 1 - float64(probed)/float64(folderCount)
			verifyUnprobed += fraction
			if fraction > 0 {
				unionUnprobedShares = append(unionUnprobedShares,
					unionUnprobedShare{es: es, fraction: fraction})
			}
		}
	}
	if folderCount > 1 {
		unionSvcSet := make(map[*gdrive.Service]bool, len(unionSvcs))
		for _, es := range unionSvcs {
			unionSvcSet[es.svc] = true
		}
		for _, email := range pool.Emails() {
			svc, stamp := pool.ClientByEmailStamped(email)
			if svc == nil || unionSvcSet[svc] {
				continue
			}
			if cache.probedCount(svc) < folderCount {
				crossUnprobed++
				crossUnprobedSvcs = append(crossUnprobedSvcs,
					enumService{svc: svc, stamp: stamp})
			}
		}
	}
	// Round 42 M1: sampled cannot-see densities for the
	// cross-unprobed accounts, measured lazily only
	// when a gate would refuse on the density-1 price
	// (probeUnprobedSample) and reused by the kept-set
	// gate. Nil until probed.
	var sampledCrossDensities []float64
	sampleCrossDensities := func(folderIDs []string) error {
		if sampledCrossDensities != nil || len(crossUnprobedSvcs) == 0 {
			return nil
		}
		densities, err := probeUnprobedSample(ctx, cache, crossUnprobedSvcs, folderIDs)
		if err != nil {
			return err
		}
		sampledCrossDensities = densities
		return nil
	}
	crossEquivalent := func(folders int) float64 {
		eq := 0.0
		for _, d := range sampledCrossDensities {
			eq += unprobedEquivalent(d, folders, crossCheckChunkFolders)
		}
		return eq
	}
	// Round 39 M1/M2/M3: price at the MEASURED cannot-see
	// density (one sparse fallback chunk no longer prices
	// every account at full per-folder fallback), seed
	// verdict age with enumeration elapsed (re-probe
	// pricing starts when verdicts were proven, not at
	// the folder phase), and scale only the listing
	// component by the actual per-call listing latency
	// (total call duration / calls at real concurrency,
	// not elapsed x 32 / calls) once the sample is real.
	density, densityKnown := cache.density()
	if !densityKnown {
		density = 1
	}
	// Round 40 M1/low: unprobed non-union accounts price
	// crossFirst at density 1 (biased-sample fix) and
	// unknown-owner proof GETs are priced work; the
	// scaleDown sample is successful listings only.
	phaseEst := deletePhaseEstimateForDensityCrossVerify(fileCount, folderCount, pool.Size(), len(unionSvcs), maxDepth, density, float64(crossUnprobed), unknownOwners, verifyUnprobed, enumElapsed)
	if listCounter.okSample() >= deleteEstimateMinListSample {
		phaseEst.scaleDown(listCounter.measuredLatency())
	}
	// The gate also fires on the unprobed worst case
	// (round 40 M1, union fraction round 41 M1): pricing
	// at density 1 but still proceeding whenever
	// enumeration itself saw no fallback would burn the
	// verify/cross-check first and refuse at the second
	// gate, identically per retry. The unknown-owner
	// proof term is excluded from THIS gate (round 41
	// low): it is priced over every enumerated node, but
	// proof only runs for kept nodes, which verify has
	// not determined yet -- a moved-out unknown-owner
	// subtree must not refuse the delete up front. The
	// post-verify gate below re-prices proof from the
	// kept set and refuses there if it still overflows.
	proofModel := time.Duration(unknownOwners) * deleteModelCallLatency /
		time.Duration(deleteParallelism)
	gateRefuses := func() bool {
		return (cache.fallbackTriggered() || phaseEst.tooDeep() || crossUnprobed > 0 ||
			verifyUnprobed > 0) &&
			phaseEst.est-proofModel > time.Until(overallDeadline)
	}
	if gateRefuses() && (crossUnprobed > 0 || verifyUnprobed > 0) {
		// Round 42 M1: before refusing on the density-1
		// unprobed price -- which false-413'd a seeable
		// tree identically on every retry, since the
		// refusal itself prevented any probing -- sample
		// each unprobed account on a spread of folders
		// and re-price at the sampled equivalent. A
		// truly invisible tree samples at density ~1
		// and still refuses here, before the verify /
		// cross-check burn. A failed probe is transient
		// (502), never a permanent 413.
		folderIDs := make([]string, 0, folderCount)
		for _, n := range nodes {
			if n.isFolder {
				folderIDs = append(folderIDs, n.id)
			}
		}
		verifyEq := verifyUnprobed
		verifyReprobe := verifyUnprobed
		if len(unionUnprobedShares) > 0 {
			svcs := make([]enumService, len(unionUnprobedShares))
			for i, share := range unionUnprobedShares {
				svcs[i] = share.es
			}
			densities, perr := probeUnprobedSample(ctx, cache, svcs, folderIDs)
			if perr != nil {
				handleEnumErrorMarks(pool, topStamp, perr)
				log.Printf("Folder delete: unprobed sample probe for %s failed: %s; nothing deleted", logRef(folderID), logErrStatus(perr))
				w.Header().Set("Retry-After", retryAfterHeader(5))
				writeErr(w, http.StatusBadGateway, "Storage is temporarily unavailable. Try again shortly.")
				return
			}
			verifyEq = 0
			verifyReprobe = 0
			for i, share := range unionUnprobedShares {
				verifyEq += share.fraction *
					unprobedEquivalent(densities[i], folderCount, enumChunkFolders)
				verifyReprobe += share.fraction * densities[i]
			}
		}
		if perr := sampleCrossDensities(folderIDs); perr != nil {
			handleEnumErrorMarks(pool, topStamp, perr)
			log.Printf("Folder delete: unprobed sample probe for %s failed: %s; nothing deleted", logRef(folderID), logErrStatus(perr))
			w.Header().Set("Retry-After", retryAfterHeader(5))
			writeErr(w, http.StatusBadGateway, "Storage is temporarily unavailable. Try again shortly.")
			return
		}
		if d, ok := cache.density(); ok {
			density = d
		}
		crossReprobe := 0.0
		for _, d := range sampledCrossDensities {
			crossReprobe += d
		}
		phaseEst = deletePhaseEstimateSampled(fileCount, folderCount, pool.Size(), len(unionSvcs), maxDepth, density, crossEquivalent(folderCount), unknownOwners, verifyEq, crossReprobe+verifyReprobe, enumElapsed)
		if listCounter.okSample() >= deleteEstimateMinListSample {
			phaseEst.scaleDown(listCounter.measuredLatency())
		}
	}
	if gateRefuses() {
		log.Printf("Folder delete: %d descendants depth %d, projected %v exceeds remaining overall budget; too large for one delete", enumTotal, maxDepth, phaseEst.est)
		writeErr(w, http.StatusRequestEntityTooLarge, tooLargeMessage(phaseEst))
		return
	}
	// Round 38 M1: no phase ctx is created here. The
	// enumeration ctx above already carries the overall
	// deadline and stays the delete-phase ctx, so a
	// high-latency tree whose work fits the overall
	// budget is never cut off by an under-budget phase
	// deadline during the pre-checks (the old extension
	// only ran after them).
	treeFolders := make(map[string]bool, len(nodes)+1)
	treeFolders[folderID] = true
	for _, n := range nodes {
		if n.isFolder {
			treeFolders[n.id] = true
		}
	}
	// Upload backstop (round 13 M1): a destination folder
	// enumeration could not see never got claimed, so its leg
	// may still be in flight into the tree. Abort before
	// deleting anything rather than delete under it.
	if uploadDestInTree(treeFolders, uploadSnapshot) {
		writeErr(w, http.StatusConflict, "An upload into part of this folder is in progress. Try again shortly.")
		return
	}
	// Round 14 H1: re-verify every enumerated folder still
	// reaches the top through fresh parent links, and the top
	// itself is still in place, BEFORE deleting any file. A
	// subfolder moved out after enumeration takes its whole
	// subtree out of the delete set (skipped, preserved).
	if inPlace, gone, perr := topStillInPlace(ctx); perr != nil {
		handleDeleteDriveError(pool, topStamp, perr)
		if st := deleteFailureStatus(ctx, cache, phaseEst); st == http.StatusRequestEntityTooLarge {
			writeErr(w, st, tooLargeMessage(phaseEst))
			return
		}
		w.Header().Set("Retry-After", retryAfterHeader(5))
		writeErr(w, http.StatusBadGateway, "Storage is temporarily unavailable. Try again shortly.")
		return
	} else if !inPlace {
		log.Printf("Folder delete: top folder %s moved out (gone=%v) during enumeration; nothing deleted", logRef(folderID), gone)
		writeErr(w, http.StatusConflict, "The folder was moved while preparing the delete. Nothing was deleted; try again.")
		return
	}
	var enumFolders []deleteNode
	for _, n := range nodes {
		if n.isFolder {
			enumFolders = append(enumFolders, n)
		}
	}
	verifyStart := time.Now()
	folderInTree, verr := verifyFolderChainsCache(ctx, pool, folderID, enumFolders, unionSvcs, svcFor, cache)
	preVerifyCost := time.Since(verifyStart)
	// Completion time of the pre-verify (round 36
	// medium): the reverify scheduler seeds lastVerify
	// from here, so the cross-check + proof time that
	// follows counts against the move-out window
	// instead of resetting it at scheduler creation.
	preVerifyEnd := time.Now()
	if verr != nil {
		log.Printf("Folder delete: folder chain verification for %s failed: %s; nothing deleted", logRef(folderID), logErrStatus(verr))
		if deleteFailureStatus(ctx, cache, phaseEst) == http.StatusRequestEntityTooLarge {
			writeErr(w, http.StatusRequestEntityTooLarge, tooLargeMessage(phaseEst))
			return
		}
		w.Header().Set("Retry-After", retryAfterHeader(5))
		writeErr(w, http.StatusBadGateway, "Storage is temporarily unavailable. Try again shortly.")
		return
	}
	skipped := 0
	kept := nodes[:0]
	for _, n := range nodes {
		if n.isFolder {
			if !folderInTree[n.id] {
				skipped++
				log.Printf("Folder delete: subfolder %s moved out of %s meanwhile; subtree skipped", logRef(n.id), logRef(folderID))
				continue
			}
		} else if !n.anyParentOK(func(parent string) bool {
			// Kept through ANY in-tree parent (round 42
			// M2): dropping a multi-parent file whose
			// first-seen parent moved out left it for
			// the cross-check to report as an outside
			// child of its other, in-tree parent --
			// a 502 abort on every identical retry.
			return parent == folderID || folderInTree[parent]
		}) {
			skipped++
			continue
		}
		kept = append(kept, n)
	}
	nodes = kept
	// Rebuild the delete-set maps for kept nodes only: a
	// moved-out folder must not satisfy nodeStillInTree or
	// the empty-check allowed set.
	treeFolders = map[string]bool{folderID: true}
	nodeIDs := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		nodeIDs[n.id] = true
		if n.isFolder {
			treeFolders[n.id] = true
		}
	}
	// Foreign-owner refusal + unknown-owner proof, on the kept
	// set only: a descendant owned outside the pool cannot be
	// permanently deleted here, and deleting the folder around
	// it would orphan it — refuse before deleting anything.
	var unknownOwnerIDs []string
	for _, n := range nodes {
		if n.owner == "" {
			unknownOwnerIDs = append(unknownOwnerIDs, n.id)
			continue
		}
		affected[n.owner] = true
		if _, ok := services[n.owner]; !ok {
			writeErr(w, http.StatusForbidden, "This folder contains files owned by an account outside the storage pool, so it cannot be deleted here.")
			return
		}
	}
	// Round 41 low: re-price from the KEPT set before
	// proof + cross-first burn anything. The first
	// estimate priced unknown-owner proof over every
	// enumerated node (kept was unknowable then, and
	// its gate excluded the proof term for exactly
	// that reason); now proof is len(unknownOwnerIDs),
	// verify is paid (verifyUnprobed 0), density
	// includes verify probes, and the seed carries
	// actual elapsed time. If the work still ahead
	// (estimate minus the paid verify pass) cannot fit
	// the remaining budget and the cost driver is
	// proven/unprobed/deep, refuse before deleting
	// anything instead of expiring in cross-first.
	{
		keptFiles, keptFolders, keptDepth := 0, 0, 0
		for _, n := range nodes {
			if n.isFolder {
				keptFolders++
			} else {
				keptFiles++
			}
			if n.depth > keptDepth {
				keptDepth = n.depth
			}
		}
		if d, ok := cache.density(); ok {
			density = d
		}
		crossUnprobedKept := 0
		if keptFolders > 1 {
			unionSvcSet := make(map[*gdrive.Service]bool, len(unionSvcs))
			for _, es := range unionSvcs {
				unionSvcSet[es.svc] = true
			}
			for _, email := range pool.Emails() {
				svc, _ := pool.ClientByEmailStamped(email)
				if svc == nil || unionSvcSet[svc] {
					continue
				}
				if cache.probedCount(svc) < keptFolders {
					crossUnprobedKept++
				}
			}
		}
		// Round 42 M1: price the cross-unprobed accounts
		// at their sampled equivalent when the first
		// gate already probed them; the full count only
		// when no sample exists yet.
		crossEqKept := float64(crossUnprobedKept)
		crossReprobeKept := float64(crossUnprobedKept)
		if sampledCrossDensities != nil {
			crossEqKept = crossEquivalent(keptFolders)
			if crossEqKept > float64(crossUnprobedKept) {
				crossEqKept = float64(crossUnprobedKept)
			}
			crossReprobeKept = 0
			for _, d := range sampledCrossDensities {
				crossReprobeKept += d
			}
			if crossReprobeKept > float64(crossUnprobedKept) {
				crossReprobeKept = float64(crossUnprobedKept)
			}
		}
		makeKeptEst := func(eq, reprobe float64) (deletePhaseEstimate, time.Duration) {
			est := deletePhaseEstimateSampled(keptFiles, keptFolders,
				pool.Size(), len(unionSvcs), keptDepth, density,
				eq, len(unknownOwnerIDs), 0, reprobe,
				actualVerdictAgeSeed(time.Since(enumStart), phaseEst.verifyFirst/2))
			ratio := 1.0
			if listCounter.okSample() >= deleteEstimateMinListSample {
				if m := listCounter.measuredLatency(); m > 0 &&
					m < deleteModelCallLatency {
					ratio = float64(m) / float64(deleteModelCallLatency)
					if ratio < 0.25 {
						ratio = 0.25
					}
				}
				est.scaleDown(listCounter.measuredLatency())
			}
			paid := time.Duration(float64(time.Duration(est.verifyFirst)*
				deleteModelCallLatency/time.Duration(deleteParallelism)) * ratio)
			return est, paid
		}
		keptEst, verifyPaid := makeKeptEst(crossEqKept, crossReprobeKept)
		keptGateRefuses := func() bool {
			return (cache.fallbackTriggered() || keptEst.tooDeep() ||
				crossUnprobedKept > 0) &&
				keptEst.est-verifyPaid > time.Until(overallDeadline)
		}
		if keptGateRefuses() && sampledCrossDensities == nil &&
			crossUnprobedKept > 0 {
			// Round 42 M1, kept-set twin of the first
			// gate: the first estimate fit at density 1
			// (or only the proof term now overflows),
			// so no sample exists; probe before
			// refusing on the unprobed worst case.
			folderIDs := make([]string, 0, keptFolders)
			for _, n := range nodes {
				if n.isFolder {
					folderIDs = append(folderIDs, n.id)
				}
			}
			if perr := sampleCrossDensities(folderIDs); perr != nil {
				handleEnumErrorMarks(pool, topStamp, perr)
				log.Printf("Folder delete: unprobed sample probe for %s failed: %s; nothing deleted", logRef(folderID), logErrStatus(perr))
				w.Header().Set("Retry-After", retryAfterHeader(5))
				writeErr(w, http.StatusBadGateway, "Storage is temporarily unavailable. Try again shortly.")
				return
			}
			if d, ok := cache.density(); ok {
				density = d
			}
			crossEqKept = crossEquivalent(keptFolders)
			if crossEqKept > float64(crossUnprobedKept) {
				crossEqKept = float64(crossUnprobedKept)
			}
			crossReprobeKept = 0
			for _, d := range sampledCrossDensities {
				crossReprobeKept += d
			}
			if crossReprobeKept > float64(crossUnprobedKept) {
				crossReprobeKept = float64(crossUnprobedKept)
			}
			keptEst, verifyPaid = makeKeptEst(crossEqKept, crossReprobeKept)
		}
		if keptGateRefuses() {
			log.Printf("Folder delete: kept-set projection %v ahead exceeds remaining overall budget; too large for one delete, nothing deleted", keptEst.est-verifyPaid)
			writeErr(w, http.StatusRequestEntityTooLarge, tooLargeMessage(keptEst))
			return
		}
		phaseEst = keptEst
		crossUnprobed = crossUnprobedKept
	}
	if len(unknownOwnerIDs) > 0 {
		allowed, proofErr := verifyCanDeleteMany(ctx, topSvc, unknownOwnerIDs)
		if proofErr != nil {
			handleDeleteDriveError(pool, topStamp, proofErr)
			log.Printf("Folder delete: canDelete proof for %d unknown-owner items in %s failed transiently: %s",
				len(unknownOwnerIDs), logRef(folderID), logErrStatus(proofErr))
			if deleteFailureStatus(ctx, cache, phaseEst) == http.StatusRequestEntityTooLarge {
				writeErr(w, http.StatusRequestEntityTooLarge, tooLargeMessage(phaseEst))
				return
			}
			w.Header().Set("Retry-After", retryAfterHeader(5))
			writeErr(w, http.StatusBadGateway, "Storage is temporarily unavailable. Try again shortly.")
			return
		}
		if !allowed {
			writeErr(w, http.StatusForbidden, "This folder contains files owned by an account outside the storage pool, so it cannot be deleted here.")
			return
		}
	}
	deleted, failures := 0, 0
	topMovedOut, topGone := false, false
	// writePartial answers a partial delete with counts
	// that always sum to enumTotal+1 (descendants + the
	// top folder, round 35 low): previously the phase
	// partial excluded the top while the top-kept
	// partials counted it as failed=1, so the same tree
	// reported inconsistent totals by path.
	writePartial := func(status int, detail string) {
		failed := enumTotal + 1 - deleted - skipped
		if topGone {
			failed-- // vanished top counts with the deleted side
		}
		if failed < 1 {
			failed = 1
		}
		writeJSON(w, status, map[string]interface{}{
			"detail":  detail,
			"deleted": deleted,
			"failed":  failed,
			"skipped": skipped,
		})
	}
	// Round 35 H1: cross-check every kept SUBFOLDER
	// through EVERY pooled account BEFORE deleting
	// anything. A hidden child in a subfolder (invisible
	// to top owner and folder owner alike) aborts the
	// delete with nothing removed instead of orphaning
	// it under a success claim. Round 36 medium: the top
	// folder itself is skipped here -- its children were
	// already enumerated through every pooled account
	// (top-level union), an account that cannot see the
	// top gives the same cannot-see verdict in both, and
	// a concurrent add into the top is caught by the
	// final top cross-check before the top is deleted
	// (folder kept, honest partial). Skipping it saves
	// one list call per account on every small delete.
	// Per-folder empty-checks remain the backstop.
	{
		var folderIDs []string
		for _, n := range nodes {
			if n.isFolder {
				folderIDs = append(folderIDs, n.id)
			}
		}
		allowed := make(map[string]bool, len(nodeIDs)+1)
		for id := range nodeIDs {
			allowed[id] = true
		}
		allowed[folderID] = true
		outside, cerr := crossCheckFoldersAllAccountsCache(ctx, pool, folderIDs, allowed, cache)
		if cerr != nil {
			handleEnumErrorMarks(pool, topStamp, cerr)
			log.Printf("Folder delete: all-account cross-check for %s failed: %s; nothing deleted", logRef(folderID), logErrStatus(cerr))
			auditLogReq(cfg, r, "delete_partial", folderID+" via "+topEmail)
			if deleteFailureStatus(ctx, cache, phaseEst) == http.StatusRequestEntityTooLarge {
				writePartial(http.StatusRequestEntityTooLarge, tooLargeMessage(phaseEst))
				return
			}
			w.Header().Set("Retry-After", retryAfterHeader(5))
			writePartial(http.StatusBadGateway, "Storage is temporarily unavailable. Try again shortly.")
			return
		}
		if outside != "" {
			log.Printf("Folder delete: %s contains item %s invisible to its folder owner; nothing deleted", logRef(folderID), logRef(outside))
			auditLogReq(cfg, r, "delete_partial", folderID+" via "+topEmail)
			writePartial(http.StatusBadGateway, "The folder contains items that cannot be deleted from here. Nothing was deleted.")
			return
		}
	}
	// Post-pre-check projection (round 37 H1): with the
	// fallback now proven or disproven by facts, if the
	// remaining delete work alone cannot fit the
	// remaining overall budget, refuse as too large
	// BEFORE deleting anything rather than expiring
	// mid-tree on every identical retry. Round 39
	// M1/M2/M3: recompute from facts first -- density
	// now includes verify+cross-check probes, verdict
	// age includes all pre-check elapsed, and the
	// listing sample includes pre-check listings.
	{
		keptFiles, keptFolders, keptDepth := 0, 0, 0
		for _, n := range nodes {
			if n.isFolder {
				keptFolders++
			} else {
				keptFiles++
			}
			if n.depth > keptDepth {
				keptDepth = n.depth
			}
		}
		if d, ok := cache.density(); ok {
			density = d
		}
		// Round 40 M3 + round 41 low: the seed must not
		// double-count the verify/cross-check elapsed
		// (the estimator adds their model time), but it
		// also must not assume they took exactly model
		// time. actualVerdictAgeSeed subtracts the model
		// time of the paid passes (verify/2 + kept proof
		// + crossFirst, from the kept-set estimate) from
		// the actual elapsed since enumeration start, so
		// projected verdict age is actual + model-ahead.
		// Every account is probed by now (crossUnprobed
		// 0) and the proof is paid (0).
		phaseEst = deletePhaseEstimateForDensityCross(keptFiles, keptFolders, pool.Size(), len(unionSvcs), keptDepth, density, 0, 0, actualVerdictAgeSeed(time.Since(enumStart), phaseEst.verifyFirst/2+phaseEst.proofCalls+phaseEst.crossFirst))
		if listCounter.okSample() >= deleteEstimateMinListSample {
			phaseEst.scaleDown(listCounter.measuredLatency())
		}
	}
	if (cache.fallbackTriggered() || phaseEst.tooDeep()) &&
		phaseEst.remainingWork() > time.Until(overallDeadline) {
		log.Printf("Folder delete: remaining work %v exceeds remaining overall budget %v; too large for one delete, nothing deleted", phaseEst.remainingWork(), time.Until(overallDeadline))
		auditLogReq(cfg, r, "delete_partial", folderID+" via "+topEmail)
		writePartial(http.StatusRequestEntityTooLarge, tooLargeMessage(phaseEst))
		return
	}
	// Enumerated id set (round 36 H2, M4 round 39):
	// items leave it ONLY when deleted/gone. A skipped
	// moved-out multi-parent item stays: its in-tree
	// parent may still list it as a child (the owner
	// listing may not report that parent link), and
	// removing it made the parent's empty-check / final
	// cross-check report it as an outside child forever
	// -- the remaining folder failed every identical
	// retry. Failed items stay too (they are still in
	// the tree). treeFolders/nodeIDs, by contrast, are
	// rebuilt from the REMAINING set after each
	// sub-batch (round 38 M2), so a skipped folder never
	// satisfies parentage for deleting its children.
	// Round 40 low: the top folder rides in the set, so
	// cross-checks pass enumeratedIDs directly instead
	// of copying up to 10,000 entries into a fresh
	// allowed map per folder sub-batch. Readers only
	// read it; deletions from it happen on this
	// goroutine between sub-batches, never concurrently
	// with a cross-check or runNodes.
	enumeratedIDs := make(map[string]bool, len(nodes)+1)
	enumeratedIDs[folderID] = true
	for _, n := range nodes {
		enumeratedIDs[n.id] = true
	}
	// deleteOne deletes a single node with the round 12
	// backstops, retrying transient Drive failures (M5).
	// counted=false with err=nil means the item moved out of
	// the tree meanwhile and was deliberately skipped.
	deleteOne := func(ctx context.Context, n deleteNode) (counted, freed bool, err error) {
		svc, stamp := svcFor(n)
		// Parentage re-verification (round 12 H1 backstop): an
		// item moved out of the tree since enumeration is
		// skipped, never deleted from its new home;
		// already-gone counts as deleted.
		var inTree, gone bool
		perr := retryTransientDriveOp(ctx, func() error {
			var verr error
			inTree, gone, verr = nodeStillInTree(ctx, svc, n.id, treeFolders)
			return verr
		})
		if perr != nil {
			handleDeleteDriveError(pool, stamp, perr)
			return false, false, perr
		}
		if gone {
			pool.AncestryDelete(n.id)
			pool.MetaDelete(n.id)
			drive.FindCacheDelete(n.id)
			// Already gone counts as deleted for the
			// response totals but frees no quota here
			// (round 34 low): crediting its bytes
			// would over-admit uploads.
			return true, false, nil
		}
		if !inTree {
			log.Printf("Folder delete: %s moved out of %s meanwhile; skipped", logRef(n.id), logRef(folderID))
			return false, false, nil
		}
		if n.isFolder {
			// Empty-check via owner AND top services
			// (round 34 union), fully paginated: never
			// delete a folder that still has children
			// outside this delete set (orphan
			// prevention), including children visible
			// to only one of the two accounts.
			emptySvcs := []enumService{{svc: svc, stamp: stamp}}
			if n.owner != "" && n.owner != topEmail {
				emptySvcs = append(emptySvcs, enumService{svc: topSvc, stamp: topStamp})
			}
			var hasOutside bool
			herr := retryTransientDriveOp(ctx, func() error {
				var verr error
				hasOutside, verr = folderHasOutsideChildrenAny(ctx, emptySvcs, n.id, enumeratedIDs)
				return verr
			})
			if herr != nil {
				handleEnumErrorMarks(pool, stamp, herr)
				return false, false, herr
			}
			if hasOutside {
				return false, false, errors.New("folder still has children")
			}
		}
		derr := retryTransientDriveOp(ctx, func() error {
			callCtx, callCancel := context.WithTimeout(ctx, driveCallTimeout)
			err := svc.Files.Delete(n.id).SupportsAllDrives(true).Context(callCtx).Do()
			callCancel()
			if err != nil && driveErrorStatus(err) == http.StatusNotFound {
				return nil // already gone
			}
			return err
		})
		if derr != nil {
			handleDeleteDriveError(pool, stamp, derr)
			return false, false, derr
		}
		pool.AncestryDelete(n.id)
		pool.MetaDelete(n.id)
		drive.FindCacheDelete(n.id)
		return true, true, nil
	}
	// runNodes deletes a batch with a bounded worker pool
	// (atomic index, no goroutine per node). Round 14 M3
	// circuit breaker: after deleteCircuitThreshold
	// CONSECUTIVE systemic failures (429/5xx/auth death —
	// every remaining node would fail the same way), the
	// batch context is cancelled and unattempted nodes count
	// as failures immediately, instead of burning up to
	// 10k x 2 ops x 3 attempts of doomed Drive calls. Any
	// success (or definitive per-item error) resets the
	// streak, so scattered failures never trip it.
	deletedBytes := map[string]int64{}
	// runNodes also returns the ids actually deleted/gone
	// (round 39 M4): only those leave enumeratedIDs.
	runNodes := func(batch []deleteNode) (deleted, failures, skipped int, deletedIDs []string, firstErr error) {
		if len(batch) == 0 {
			return 0, 0, 0, nil, nil
		}
		batchCtx, cancelBatch := context.WithCancel(ctx)
		defer cancelBatch()
		workers := deleteParallelism
		if workers > len(batch) {
			workers = len(batch)
		}
		var nextIdx atomic.Int64
		var systemicStreak atomic.Int64
		var tripped atomic.Bool
		var wg sync.WaitGroup
		var mu sync.Mutex
		for wkr := 0; wkr < workers; wkr++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(nextIdx.Add(1) - 1)
					if i >= len(batch) {
						return
					}
					if tripped.Load() || ctx.Err() != nil {
						// Circuit breaker, or round 39 low:
						// expired overall ctx short-circuits
						// the remaining items as failures
						// without doomed Drive calls.
						mu.Lock()
						failures++
						if firstErr == nil && ctx.Err() != nil {
							firstErr = ctx.Err()
						}
						mu.Unlock()
						continue
					}
					counted, freed, err := deleteOne(batchCtx, batch[i])
					if err != nil && isSystemicDriveError(err) && ctx.Err() == nil {
						if systemicStreak.Add(1) >= int64(deleteCircuitThreshold) &&
							tripped.CompareAndSwap(false, true) {
							log.Printf("Folder delete: circuit breaker tripped after %d consecutive systemic failures; aborting batch", deleteCircuitThreshold)
							cancelBatch()
						}
					} else {
						systemicStreak.Store(0)
					}
					mu.Lock()
					if err != nil {
						failures++
						if firstErr == nil {
							firstErr = err
						}
					} else if counted {
						deleted++
						deletedIDs = append(deletedIDs, batch[i].id)
						if freed && batch[i].owner != "" && batch[i].size > 0 {
							deletedBytes[batch[i].owner] += batch[i].size
						}
					} else {
						// Moved out mid-delete and
						// deliberately preserved: count
						// it (round 33 low — previously
						// these vanished from every
						// total in the response).
						skipped++
					}
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		return deleted, failures, skipped, deletedIDs, firstErr
	}
	// Files first (every depth, one pool), then folders
	// deepest-level-first with level-stop (see func comment).
	// Round 33 HIGH: both phases run in sub-batches with
	// periodic chain re-verification between them. A
	// subfolder (or the top) moved out of the tree after the
	// pre-delete verification previously kept its files in
	// the delete set — their direct parents still pointed at
	// the moved folder, satisfying nodeStillInTree — so the
	// subtree was emptied in its new home. Now a moved-out
	// subtree leaves the remaining set at the next
	// re-verification and is counted skipped, preserved.
	var remainingFiles, remainingFolders []deleteNode
	for _, n := range nodes {
		if n.isFolder {
			remainingFolders = append(remainingFolders, n)
		} else {
			remainingFiles = append(remainingFiles, n)
		}
	}
	sort.Slice(remainingFolders, func(i, j int) bool { return remainingFolders[i].depth > remainingFolders[j].depth })
	var firstErr error
	// Round 34 H1: adaptive reverify scheduling seeded with
	// the pre-delete verification cost, verifying only
	// ancestors of remaining items. Round 36 medium:
	// lastVerify is the pre-verify COMPLETION time, not
	// now -- the cross-check duration after it is part
	// of the move-out window and must count toward the
	// first reverify being due.
	sch := &deleteReverifyScheduler{lastVerify: preVerifyEnd, lastCost: preVerifyCost}
	hadFiles := len(remainingFiles) > 0
	// enumeratedIDs is declared before deleteOne (see
	// there): deleted/gone leave it, skipped/failed stay.
	folderByID := make(map[string]deleteNode, len(remainingFolders))
	for _, n := range remainingFolders {
		folderByID[n.id] = n
	}
	// Round 37 low: seed the scheduler cost with the
	// needed-ancestor share of the pre-verify, not the
	// whole-tree verify cost. A wide tree's reverify
	// touches ~no folders, but the unscaled seed made
	// the first reverify wait out a cost it would
	// never pay again.
	if len(enumFolders) > 0 {
		needed0 := neededAncestorFolders(folderID, remainingFiles, remainingFolders, folderByID)
		sch.lastCost = preVerifyCost * time.Duration(len(needed0)+1) /
			time.Duration(len(enumFolders)+1)
	}
	rebuildDeleteSet := func() {
		treeFolders = map[string]bool{folderID: true}
		nodeIDs = make(map[string]bool, len(remainingFiles)+len(remainingFolders))
		for _, n := range remainingFiles {
			nodeIDs[n.id] = true
		}
		for _, n := range remainingFolders {
			nodeIDs[n.id] = true
			treeFolders[n.id] = true
		}
	}
	// reverifyChains re-checks top parentage and the chain to
	// the top of every folder that still gates a remaining
	// item (neededAncestorFolders), dropping moved-out
	// subtrees from the remaining set. An unverifiable chain
	// is an error: the caller stops and counts the rest as
	// failed rather than deleting blind.
	reverifyChainsMode := func(all bool) error {
		start := time.Now()
		defer func() {
			if all {
				// Round 38 low: the all-folders verify is
				// far more expensive than a needed-ancestor
				// reverify; recording its cost contaminated
				// the scheduler (interval + sticky trigger
				// backoff) for the whole folder phase. It
				// still proves freshness: update lastVerify
				// and the item counter only.
				sch.lastVerify = time.Now()
				sch.itemsSince = 0
				return
			}
			sch.record(time.Since(start), time.Now())
		}()
		inPlace, gone, perr := topStillInPlace(ctx)
		if perr != nil {
			handleDeleteDriveError(pool, topStamp, perr)
			return perr
		}
		if !inPlace {
			skipped += len(remainingFiles) + len(remainingFolders)
			remainingFiles, remainingFolders = nil, nil
			topMovedOut, topGone = !gone, gone
			rebuildDeleteSet()
			return nil
		}
		needed := neededAncestorFolders(folderID, remainingFiles, remainingFolders, folderByID)
		if all {
			// Round 37 M2: verify EVERY remaining
			// folder, not only needed ancestors --
			// a leaf folder that moved out during
			// the file phase is nobody's ancestor,
			// so needed-only verification kept it
			// and the pre-folder cross-check then
			// listed its NEW home, false-blocking
			// the whole folder phase on a child
			// added there.
			needed = remainingFolders
		}
		folderInTree, verr := verifyFolderChainsCache(ctx, pool, folderID, needed, unionSvcs, svcFor, cache)
		if verr != nil {
			return verr
		}
		// An item survives iff its parent chain gates are
		// all in-tree: parent is the top, or the parent
		// folder was needed and verified in-tree. A
		// remaining folder whose own chain broke but
		// whose parent is in-tree stays for its per-node
		// parentage check to skip it (preserved).
		parentOK := func(parent string) bool {
			if parent == folderID {
				return true
			}
			inTree, verified := folderInTree[parent]
			return verified && inTree
		}
		keptFolders := remainingFolders[:0]
		for _, n := range remainingFolders {
			if n.anyParentOK(parentOK) && (!all || folderInTree[n.id]) {
				keptFolders = append(keptFolders, n)
			} else {
				skipped++
				log.Printf("Folder delete: subfolder %s moved out of %s during delete; subtree skipped", logRef(n.id), logRef(folderID))
			}
		}
		remainingFolders = keptFolders
		keptFiles := remainingFiles[:0]
		for _, n := range remainingFiles {
			if n.anyParentOK(parentOK) {
				keptFiles = append(keptFiles, n)
			} else {
				skipped++
			}
		}
		remainingFiles = keptFiles
		rebuildDeleteSet()
		return nil
	}
	reverifyChains := func() error { return reverifyChainsMode(false) }
	reverifyAllFolders := func() error { return reverifyChainsMode(true) }
	// stopUnverifiable counts everything remaining as failed
	// when chain re-verification itself fails mid-delete.
	stopUnverifiable := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
		failures += len(remainingFiles) + len(remainingFolders)
		remainingFiles, remainingFolders = nil, nil
	}
	// If the pre-verify already aged past the interval
	// during cross-check/proofs, re-verify BEFORE the
	// first file delete (round 36 medium), not after
	// the first sub-batch.
	if len(remainingFiles) > 0 && sch.due(time.Now()) {
		if err := reverifyChains(); err != nil {
			log.Printf("Folder delete: chain re-verification for %s failed before delete phase: %s; remaining items kept", logRef(folderID), logErrStatus(err))
			stopUnverifiable(err)
		}
	}
	var lastChunkDur time.Duration
	for len(remainingFiles) > 0 {
		if ctx.Err() != nil {
			// Round 39 low: expired ctx short-circuits
			// the file loop; remaining items are honest
			// failures, not a stream of doomed calls.
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			failures += len(remainingFiles)
			remainingFiles = nil
			break
		}
		// Round 39 low: reverify BEFORE a sub-batch that
		// would straddle the interval (window = interval
		// + sub-batch + reverify, not interval alone).
		if sch.dueWithin(time.Now(), lastChunkDur) && lastChunkDur > 0 {
			if err := reverifyChains(); err != nil {
				log.Printf("Folder delete: chain re-verification for %s failed mid-delete: %s; remaining items kept", logRef(folderID), logErrStatus(err))
				stopUnverifiable(err)
				break
			}
			if len(remainingFiles) == 0 {
				break
			}
		}
		chunk := remainingFiles
		if len(chunk) > deleteSubBatchSize {
			chunk = chunk[:deleteSubBatchSize]
		}
		chunkStart := time.Now()
		d, f, sk, deletedIDs, ferr := runNodes(chunk)
		lastChunkDur = time.Since(chunkStart)
		deleted += d
		failures += f
		skipped += sk
		if firstErr == nil {
			firstErr = ferr
		}
		sch.itemsSince += len(chunk)
		remainingFiles = remainingFiles[len(chunk):]
		// Round 38 M2 + round 39 M4: rebuild the
		// remaining-set maps after every sub-batch, but
		// enumeratedIDs loses ONLY deleted/gone ids --
		// skipped/failed items stay allowed (see the
		// enumeratedIDs declaration).
		for _, id := range deletedIDs {
			delete(enumeratedIDs, id)
		}
		rebuildDeleteSet()
		if len(remainingFiles) > 0 && sch.due(time.Now()) {
			if err := reverifyChains(); err != nil {
				log.Printf("Folder delete: chain re-verification for %s failed mid-delete: %s; remaining items kept", logRef(folderID), logErrStatus(err))
				stopUnverifiable(err)
				break
			}
		}
	}
	// Round 36 H2: repeat the all-account cross-check
	// over the remaining subfolders immediately before
	// the folder phase. The pre-delete cross-check left
	// the whole file phase as a window: a hidden child
	// added into a subfolder during it (invisible to the
	// folder owner and top owner) passed the owner+top
	// empty-check and orphaned when the subfolder
	// deleted. Allowed is the enumerated set + top: a
	// child added during the file phase is by
	// definition not enumerated, while a moved-out
	// subfolder's enumerated contents do not false-block
	// (see enumeratedIDs). Folder-only
	// trees skip this (the pre-check is still fresh).
	// Cost: one more ceil(folders/25) listings per
	// account, budgeted in deletePhaseDeadline.
	if hadFiles && failures == 0 && !topMovedOut && !topGone &&
		len(remainingFolders) > 0 {
		// Round 37 M2: drop folders that moved out
		// during the file phase BEFORE cross-checking,
		// so their new home's children cannot
		// false-block the folder phase. A hidden child
		// added into a folder still in the tree is
		// still caught by the cross-check below.
		if err := reverifyAllFolders(); err != nil {
			log.Printf("Folder delete: chain re-verification for %s failed before folder phase: %s; remaining folders kept", logRef(folderID), logErrStatus(err))
			stopUnverifiable(err)
		}
	}
	if hadFiles && failures == 0 && !topMovedOut && !topGone &&
		len(remainingFolders) > 0 {
		folderIDs := make([]string, 0, len(remainingFolders))
		allowed := enumeratedIDs // round 40 low: no per-batch copy
		for _, n := range remainingFolders {
			folderIDs = append(folderIDs, n.id)
		}
		outside, cerr := crossCheckFoldersAllAccountsCache(ctx, pool, folderIDs, allowed, cache)
		if cerr != nil || outside != "" {
			if cerr != nil {
				// Health-mark every relevant account
				// (round 39 low), not only the first.
				handleEnumErrorMarks(pool, topStamp, cerr)
				if firstErr == nil {
					firstErr = cerr
				}
			}
			log.Printf("Folder delete: pre-folder-phase cross-check for %s found outside=%s err=%s; folders kept", logRef(folderID), logRef(outside), logErrStatus(cerr))
			failures += len(remainingFolders)
			remainingFolders = nil
		}
	}
	for len(remainingFolders) > 0 {
		if ctx.Err() != nil && failures == 0 {
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			failures += len(remainingFolders)
			remainingFolders = nil
			break
		}
		if failures > 0 {
			// Level-stop: folders never attempted because
			// a child delete failed are failures too --
			// the partial response must account for
			// every remaining item (round 33 low).
			failures += len(remainingFolders)
			remainingFolders = nil
			break
		}
		if sch.dueWithin(time.Now(), lastChunkDur) {
			if err := reverifyChains(); err != nil {
				log.Printf("Folder delete: chain re-verification for %s failed mid-delete: %s; remaining folders kept", logRef(folderID), logErrStatus(err))
				stopUnverifiable(err)
				break
			}
			if len(remainingFolders) == 0 {
				break
			}
		}
		// Sub-batch within the deepest level (round 34
		// medium): a 5000-folder level previously ran
		// ~117s with no reverify at all.
		j := 0
		for j < len(remainingFolders) && remainingFolders[j].depth == remainingFolders[0].depth {
			j++
		}
		if j > deleteSubBatchSize {
			j = deleteSubBatchSize
		}
		// Round 39 M5: while final-cross-check re-probe
		// is active (aged cannot-see verdicts in this
		// batch), shrink the sub-batch so the final
		// check fits one worker wave. Honest window: a
		// sharing change can hide a child only if it
		// lands after the verdict that filtered the
		// account -- at most cannotSeeFinalTTL old at
		// filter time -- plus this shrunk batch's final
		// cross-check (round 40 M4: one-call jobs in
		// parallel waves, aged ids individual) plus its
		// delete. At 250ms/call and 12 accounts
		// that is ~90s + ~5s worst case + ~1s, not the
		// old ~114s
		// (128 folders, multi-wave fallback); the owner+
		// top empty-check still catches adds visible to
		// either of those accounts inside the window.
		{
			batchIDs := make([]string, 0, j)
			for _, n := range remainingFolders[:j] {
				batchIDs = append(batchIDs, n.id)
			}
			j = shrinkBatchForAged(cache, batchIDs, j, pool.Size())
		}
		// Round 37 M3: cross-check THIS sub-batch
		// through every pooled account immediately
		// before deleting it, including folder-only
		// trees (which skip the pre-folder cross-check
		// and previously left the whole folder phase
		// as the concurrent-add window: ~2.5-3min on a
		// 5000-folder/12-account tree). A parentage
		// pre-check first excludes folders that moved
		// out (M2: their new home must not false-block;
		// deleteOne skips them), then the cross-check
		// lists only in-tree folders, cache-filtered
		// per account. Remaining window: see the M5
		// bound above (verdict age at filter + final
		// cross-check + sub-batch delete); the owner+top
		// empty-check still catches adds visible to
		// either of those accounts.
		{
			batch := remainingFolders[:j]
			parentsByID, perr := fetchFolderParentsCache(ctx, pool, batch, svcFor, cache)
			if perr != nil {
				if firstErr == nil {
					firstErr = perr
				}
				failures += len(remainingFolders)
				remainingFolders = nil
				break
			}
			var folderIDs []string
			for _, n := range batch {
				for _, parent := range parentsByID[n.id] {
					if treeFolders[parent] {
						folderIDs = append(folderIDs, n.id)
						break
					}
				}
			}
			// Round 41 M3: verdicts can age past
			// cannotSeeFinalTTL DURING fetchFolderParents
			// (a slow parentage pass), after the shrink
			// check above already passed at full size.
			// Re-check now, at the point the final
			// cross-check is about to re-probe them, and
			// split the sub-batch: only the shrunk head
			// is checked + deleted this round, the tail
			// stays for the next sub-batch (whose own
			// shrink check now sees the aged verdicts).
			if shrunk := shrinkBatchForAged(cache, folderIDs, j, pool.Size()); shrunk < j {
				j = shrunk
				head := make(map[string]bool, j)
				for _, n := range remainingFolders[:j] {
					head[n.id] = true
				}
				keptIDs := folderIDs[:0]
				for _, id := range folderIDs {
					if head[id] {
						keptIDs = append(keptIDs, id)
					}
				}
				folderIDs = keptIDs
			}
			allowed := enumeratedIDs // round 40 low: no copy
			// Final cross-check (round 38 M3): aged
			// cannot-see verdicts re-probed.
			outside, cerr := crossCheckFoldersAllAccountsCacheFinal(ctx, pool, folderIDs, allowed, cache, true)
			if cerr != nil || outside != "" {
				if cerr != nil {
					handleEnumErrorMarks(pool, topStamp, cerr)
					if firstErr == nil {
						firstErr = cerr
					}
				}
				log.Printf("Folder delete: sub-batch cross-check for %s found outside=%s err=%s; folders kept", logRef(folderID), logRef(outside), logErrStatus(cerr))
				failures += len(remainingFolders)
				remainingFolders = nil
				break
			}
		}
		chunkStart := time.Now()
		d, f, sk, deletedIDs, ferr := runNodes(remainingFolders[:j])
		lastChunkDur = time.Since(chunkStart)
		deleted += d
		failures += f
		skipped += sk
		if firstErr == nil {
			firstErr = ferr
		}
		sch.itemsSince += j
		for _, id := range deletedIDs {
			delete(enumeratedIDs, id)
		}
		remainingFolders = remainingFolders[j:]
		rebuildDeleteSet() // round 38 M2, see file phase
	}
	// Round 34 quota: credit freed bytes against the cached
	// quota WITHOUT cancelling pending deductions or
	// invalidating (see drive.CreditQuotaAfterDeleteSnapshot --
	// cancel+invalidate double-counted the delete against a
	// fresh probe). Accounts with no usable cached row, and
	// affected accounts that freed nothing, invalidate for a
	// fresh probe instead.
	var invalidateEmails []string
	for e := range affected {
		if freed := deletedBytes[e]; freed > 0 &&
			pool.CreditQuotaAfterDeleteSnapshot(e, freed, quotaSnaps[e]) {
			continue
		}
		invalidateEmails = append(invalidateEmails, e)
	}
	pool.InvalidateQuota(invalidateEmails...)
	if failures > 0 {
		log.Printf("Folder %s delete partial: %d deleted, %d failed, %d skipped (first: %s); remaining tree kept", logRef(folderID), deleted, failures, skipped, logErrStatus(firstErr))
		auditLogReq(cfg, r, "delete_partial", folderID+" via "+topEmail)
		// Overall expiry with proven fallback / depth
		// dominance is a too-large partial (413), not a
		// transient 502 (round 38 low, one rule round 39).
		status := deleteFailureStatus(ctx, cache, phaseEst)
		writePartial(status, "Some items in the folder could not be deleted. The remaining folder was kept; try again.")
		return
	}
	if topMovedOut || topGone {
		// The top left (or vanished) mid-delete and the
		// remaining contents were preserved with it.
		log.Printf("Folder %s moved out during delete (gone=%v); %d deleted, %d skipped preserved", logRef(folderID), topGone, deleted, skipped)
		auditLogReq(cfg, r, "delete_partial", folderID+" via "+topEmail)
		writePartial(http.StatusConflict, "The folder was moved during the delete, so its remaining contents were kept in the new location.")
		return
	}
	// Top folder: upload backstop + empty-check (concurrent adds
	// after enumeration), fully paginated.
	if uploadDestInTree(treeFolders, uploadSnapshot) {
		log.Printf("Folder %s kept: upload into the tree started during delete", logRef(folderID))
		auditLogReq(cfg, r, "delete_partial", folderID+" via "+topEmail)
		writePartial(http.StatusConflict, "An upload into the folder is in progress. The folder was kept; try again shortly.")
		return
	}
	var hasChildren bool
	herr := retryTransientDriveOp(ctx, func() error {
		var verr error
		// Allowed = enumerated set (round 39 M4): a
		// skipped multi-parent child still parented to
		// the top is preserved under its other parent
		// when the top deletes; it must not keep the
		// top forever. A genuinely new add is not
		// enumerated and still blocks.
		hasChildren, verr = folderHasOutsideChildren(ctx, topSvc, folderID, enumeratedIDs)
		return verr
	})
	if herr == nil && !hasChildren {
		// Final top cross-check through every pooled
		// account (round 33 M5 / 34 H2, batch form round
		// 35): a child added to the top during the delete
		// and invisible to the top owner must keep the
		// folder. Attribution: the failing account's
		// stamp, handled exactly once below (round 35
		// medium -- previously the top owner was also
		// stamped for another account's error).
		allowed := enumeratedIDs // round 40 low: no per-batch copy
		outside, cerr := crossCheckFoldersAllAccountsCacheFinal(ctx, pool, []string{folderID}, allowed, cache, true)
		if outside != "" {
			hasChildren = true
		}
		if cerr != nil {
			herr = cerr
		}
	}
	if herr != nil || hasChildren {
		if herr != nil {
			// Every relevant account health-marked
			// (round 39 low), not only the first stamp.
			handleEnumErrorMarks(pool, topStamp, herr)
		}
		log.Printf("Folder %s not empty after emptying (has=%v err=%s); kept", logRef(folderID), hasChildren, logErrStatus(herr))
		auditLogReq(cfg, r, "delete_partial", folderID+" via "+topEmail)
		status := http.StatusBadGateway
		if herr != nil {
			// Top-final failure classification via the
			// overall ctx (round 39 low): expiry with
			// proven fallback/depth is 413, not 502.
			status = deleteFailureStatus(ctx, cache, phaseEst)
		}
		writePartial(status, "New items appeared in the folder while deleting. The folder was kept; try again.")
		return
	}
	// Round 14 H1: recheck top parentage immediately before
	// deleting the top folder itself — moved out during the
	// delete phase, the (now empty) folder is kept in its new
	// home instead of being deleted there. Already-gone is
	// success (the delete call below would 404 the same way).
	if inPlace, gone, perr := topStillInPlace(ctx); perr != nil {
		handleDeleteDriveError(pool, topStamp, perr)
		log.Printf("Folder %s top parentage recheck failed: %s; kept", logRef(folderID), logErrStatus(perr))
		auditLogReq(cfg, r, "delete_partial", folderID+" via "+topEmail)
		writePartial(deleteFailureStatus(ctx, cache, phaseEst), "Folder contents were deleted, but the folder itself could not be verified. Try again.")
		return
	} else if !inPlace && !gone {
		log.Printf("Folder %s moved out during delete; empty folder kept in its new home", logRef(folderID))
		auditLogReq(cfg, r, "delete_partial", folderID+" via "+topEmail)
		writePartial(http.StatusConflict, "The folder was moved during the delete, so the empty folder was kept in its new location.")
		return
	}
	derr := retryTransientDriveOp(ctx, func() error {
		delCtx, delCancel := context.WithTimeout(ctx, driveCallTimeout)
		err := topSvc.Files.Delete(folderID).SupportsAllDrives(true).Context(delCtx).Do()
		delCancel()
		if err != nil && driveErrorStatus(err) == http.StatusNotFound {
			return nil
		}
		return err
	})
	if derr != nil {
		handleDeleteDriveError(pool, topStamp, derr)
		log.Printf("Failed to delete emptied folder %s: %s", logRef(folderID), logErrStatus(derr))
		auditLogReq(cfg, r, "delete_partial", folderID+" via "+topEmail)
		status := driveErrorStatus(derr)
		if deleteFailureStatus(ctx, cache, phaseEst) == http.StatusRequestEntityTooLarge {
			status = http.StatusRequestEntityTooLarge
		}
		// Honest partial with counts (round 39 low): the
		// top is deleted only when everything succeeded.
		writePartial(status, "Folder contents were deleted, but the folder itself could not be deleted. Try again.")
		return
	}
	pool.AncestryDelete(folderID)
	pool.MetaDelete(folderID)
	drive.FindCacheDelete(folderID)
	log.Printf("Permanently deleted folder %s (%d descendants) via %s", logRef(folderID), deleted, logRef(topEmail))
	auditLogReq(cfg, r, "delete", folderID+" via "+topEmail)
	resp := map[string]interface{}{
		"status":  "success",
		"account": topEmail,
		"deleted": deleted + 1,
		"message": "Deleted permanently. Storage quota freed.",
	}
	if skipped > 0 {
		// Items moved out of the tree during the delete were
		// preserved in their new home (round 14 H1).
		resp["skipped"] = skipped
	}
	writeJSON(w, http.StatusOK, resp)
}

// fileOwnedByEmail reports whether email is among the file's
// known owners (normalized comparison).
func fileOwnedByEmail(f *gdrive.File, email string) bool {
	if f == nil || email == "" {
		return false
	}
	want := normalizeEmailFast(email)
	for _, o := range f.Owners {
		if o != nil && o.EmailAddress != "" && normalizeEmailFast(o.EmailAddress) == want {
			return true
		}
	}
	return false
}

// isOwnerResult detects the non-owner fallback case: the returned client is
// merely a viewer, and the actual owner email (if any) is outside the pool.
// An owner entry with an empty EmailAddress (Drive sometimes omits it,
// e.g. shared-drive items) is UNKNOWN, not foreign (L14): it must not
// turn a Drive failure into a misleading "owned outside the pool" 403.
// Only a non-empty owner that matches neither the acting account nor
// any pooled account is foreign; Drive itself remains the arbiter for
// the unknown case (its 403 is mapped by driveErrorStatus).
func isOwnerResult(found *drive.Found, fileID string, pool *drive.Pool) bool {
	if found.File == nil || len(found.File.Owners) == 0 {
		return true
	}
	acting := drive.NormalizeAccountEmail(found.Email)
	known := false
	for _, owner := range found.File.Owners {
		if owner == nil {
			continue
		}
		email := drive.NormalizeAccountEmail(owner.EmailAddress)
		if email == "" {
			continue
		}
		known = true
		if email == acting {
			return true
		}
		if pool != nil {
			for _, pooled := range pool.Emails() {
				if email == drive.NormalizeAccountEmail(pooled) {
					return true
				}
			}
		}
	}
	return !known
}

// RestoreFile handles POST /api/files/:file_id/restore — undo a trash move.
// Trashed state never blocks restore (that is its whole purpose), but the
// item must still belong to the archive subtree.
func RestoreFile(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileID := r.PathValue("file_id")
		if !isValidDriveID(fileID) {
			writeErr(w, http.StatusBadRequest, "Invalid file_id.")
			return
		}
		found := pool.FindFileOwner(r.Context(), fileID)
		if found == nil && boundedReload(r.Context(), pool.ReloadThrottled) {
			found = pool.FindFileOwner(r.Context(), fileID)
		}
		if found == nil {
			if poolScanMayBeTransient(pool) {
				writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
				return
			}
			writeErr(w, http.StatusNotFound, "File not found in the storage pool.")
			return
		}
		verdict := pool.CheckWithinArchiveRootAllowTrashedFresh(r.Context(), found.Service, fileID, found.Stamp)
		verdictAt := time.Now()
		if verdict.Uncertain {
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		}
		if !verdict.Allowed {
			writeErr(w, http.StatusForbidden, "File is outside the archive.")
			return
		}
		// Round 13 M1: check+restore atomic against a tree-delete
		// claim registering (see DeleteFile).
		releaseGate, blocked, berr := lockMutationGateChecked(r.Context(), pool, found.Service, found.Stamp, fileID)
		if berr != nil {
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		} else if blocked {
			writeErr(w, http.StatusConflict, "That folder is being deleted. Try again shortly.")
			return
		}
		defer releaseGate()
		// Round 35 low: re-verdict inside the gate when
		// the pre-gate verdict aged queued behind claims
		// (same rule as single-file delete).
		if time.Since(verdictAt) >= deleteVerdictFreshWindow {
			walkCtx, cancelWalk := inGateWalkCtx(r.Context())
			verdict = pool.CheckWithinArchiveRootAllowTrashedFresh(walkCtx, found.Service, fileID, found.Stamp)
			cancelWalk()
			if verdict.Uncertain {
				writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
				return
			}
			if !verdict.Allowed {
				writeErr(w, http.StatusForbidden, "File is outside the archive.")
				return
			}
		}
		untrash := &gdrive.File{Trashed: false}
		untrash.ForceSendFields = []string{"Trashed"}
		untrashCtx, untrashCancel := context.WithTimeout(r.Context(), driveCallTimeout)
		_, err := found.Service.Files.Update(fileID, untrash).SupportsAllDrives(true).Context(untrashCtx).Do()
		untrashCancel()
		if err != nil {
			handleDeleteDriveError(pool, found.Stamp, err)
			if !isOwnerResult(found, fileID, pool) {
				writeErr(w, http.StatusForbidden, "This file is owned by an account outside the storage pool, so it cannot be restored here.")
				return
			}
			log.Printf("Failed to restore %s: %s", logRef(fileID), logErrStatus(err))
			if driveErrorStatus(err) == http.StatusNotFound || isTransientDriveError(err) {
				// Ambiguous/gone: cached trashed/ancestry
				// state may no longer match Drive
				// (round 33 low).
				pool.AncestryDelete(fileID)
				pool.MetaDelete(fileID)
				drive.FindCacheDelete(fileID)
			}
			// 404/403 stay distinguishable; upstream faults are
			// 502, not a generic 500 (L14).
			writeErr(w, driveErrorStatus(err), "Restore failed.")
			return
		}
		pool.AncestryDelete(fileID)
		pool.MetaDelete(fileID)
		drive.FindCacheDelete(fileID)
		auditLogReq(cfg, r, "restore", fileID+" via "+found.Email)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"account": found.Email,
			"message": "Restored from trash.",
		})
	})
}
