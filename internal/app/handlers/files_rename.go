package handlers

import (
	"context"
	"hash/fnv"
	"log"
	"net/http"
	"strings"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
)

// Rename/move serialization (L15, narrowed round 10). A move
// reads the file's current parents and then issues
// addParents+removeParents for that snapshot; two concurrent
// moves of the SAME file could each remove only the parents
// they saw and leave the file in two folders — a per-file
// (striped) lock closes that. Only a FOLDER move needs the
// global lock, for the cross-file race of moving folder A into
// B while B moves into A; renames and file moves no longer
// queue behind an unrelated slow folder move (or each other).
// The owner scan and pool reload also run BEFORE any lock is
// taken; under the lock the metadata snapshot is refreshed, so
// the parents/name the update is built from are current.
// renameMoveSem is the global folder-move lock as a 1-slot
// channel so acquisition can time out / respect request
// cancellation instead of queueing unboundedly.
var renameMoveSem = make(chan struct{}, 1)

// renameMoveStripes are the per-file locks (hashed by file id,
// bounded memory): same file serializes, unrelated files only
// collide on a hash stripe.
var renameMoveStripes = func() [64]chan struct{} {
	var stripes [64]chan struct{}
	for i := range stripes {
		stripes[i] = make(chan struct{}, 1)
	}
	return stripes
}()

func renameMoveStripe(fileID string) chan struct{} {
	h := fnv.New32a()
	_, _ = h.Write([]byte(fileID))
	return renameMoveStripes[h.Sum32()%uint32(len(renameMoveStripes))]
}

// renameMoveTimeout bounds each phase of a rename/move (owner
// lookup, lock wait, fresh ancestry walks + update): the
// sequential fresh walks previously stacked per-call timeouts
// with no overall deadline while holding the lock.
const renameMoveTimeout = 90 * time.Second

// lockRenameMove takes the global folder-move lock and returns
// its release function.
func lockRenameMove() func() {
	renameMoveSem <- struct{}{}
	return func() { <-renameMoveSem }
}

// lockRenameMoveCtx is lockRenameMove bounded by ctx: ok=false
// when ctx ends first (nothing held).
func lockRenameMoveCtx(ctx context.Context) (func(), bool) {
	return lockSemCtx(ctx, renameMoveSem)
}

// lockSemCtx takes a 1-slot channel semaphore bounded by ctx.
func lockSemCtx(ctx context.Context, sem chan struct{}) (func(), bool) {
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, true
	case <-ctx.Done():
		return nil, false
	}
}

// boundedReload runs reload (pool.ReloadThrottled) but bounds
// the CALLER's wait by ctx (round 10): ReloadThrottled's load
// itself is detached and may run up to its own bound after the
// caller disconnects, and the rename handler previously waited
// it out (holding the global lock) for a client that was gone.
// The load continues detached for other callers; only the wait
// is abandoned. The goroutine is bounded by the load's own
// timeout and its result channel is buffered, so it never
// blocks on send.
func boundedReload(ctx context.Context, reload func(context.Context) bool) bool {
	if ctx.Err() != nil {
		return false
	}
	done := make(chan bool, 1)
	go func() { done <- reload(ctx) }()
	select {
	case ok := <-done:
		return ok
	case <-ctx.Done():
		return false
	}
}

// RenameMoveFile handles PATCH /api/files/:file_id: rename and/or move one item
// inside the archive subtree. Auth is attached at the route.
//
// The target parent must also be inside the archive, and only the owning
// account can change a file (mirrors the delete ownership rule).
func RenameMoveFile(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileID := r.PathValue("file_id")
		if !isValidDriveID(fileID) {
			writeErr(w, http.StatusBadRequest, "Invalid file_id.")
			return
		}
		if fileID == cfg.RootFolderID() {
			writeErr(w, http.StatusForbidden, "The archive root folder cannot be renamed or moved.")
			return
		}

		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		name := sanitizeName(trim(body["name"]))
		parentID := trim(body["parent_id"])
		if name == "" && parentID == "" {
			writeErr(w, http.StatusBadRequest, "Name atau parent_id wajib diisi.")
			return
		}
		if trim(body["name"]) != "" && name == "" {
			writeErr(w, http.StatusBadRequest, "Invalid name.")
			return
		}
		if parentID != "" {
			if !isValidDriveID(parentID) {
				writeErr(w, http.StatusBadRequest, "Invalid parent_id.")
				return
			}
			if parentID == fileID {
				writeErr(w, http.StatusBadRequest, "A folder cannot be moved into itself.")
				return
			}
		}

		// Round 11 M1: an item inside a tree being permanently
		// deleted, or a destination inside it, must not be
		// renamed/moved mid-delete.
		if folderDeleteInProgress(fileID) || folderDeleteInProgress(parentID) {
			writeErr(w, http.StatusConflict, "That folder is being deleted. Try again shortly.")
			return
		}
		// Owner lookup (+ reload fallback) BEFORE any lock
		// (round 10): the pool-wide scan and a possible pool
		// reload are the slowest phases and need no
		// serialization; holding the global lock across them
		// stalled every other rename/move. The reload wait is
		// bounded by ctx (boundedReload).
		lookupCtx, lookupCancel := context.WithTimeout(r.Context(), renameMoveTimeout)
		found := pool.FindFileOwner(lookupCtx, fileID)
		if found == nil {
			// Fallback: a new account may have been connected meanwhile.
			if boundedReload(lookupCtx, pool.ReloadThrottled) {
				found = pool.FindFileOwner(lookupCtx, fileID)
			}
		}
		lookupCancel()
		if found == nil {
			if poolScanMayBeTransient(pool) {
				writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
				return
			}
			writeErr(w, http.StatusNotFound, "File not found in the storage pool.")
			return
		}
		if found.File != nil && found.File.Trashed {
			writeErr(w, http.StatusGone, "File is in the trash. Restore it before renaming or moving.")
			return
		}

		// Lock scope by operation kind: a folder move takes
		// the global lock (cross-folder cycle race); a rename
		// or file move takes only the file's stripe (same-file
		// parents-snapshot race). An unknown type (nil File)
		// is treated as a folder, fail-safe.
		isFolderMove := parentID != "" &&
			(found.File == nil || found.File.MimeType == drive.FolderMimeType)
		// Separate budgets for lock wait and the operation
		// itself: sharing one deadline meant acquiring the lock
		// at second ~89 left the walks/update no time and
		// answered a misleading 404. The holder is bounded by
		// its own operation budget, so the wait is bounded too.
		lockCtx, lockCancel := context.WithTimeout(r.Context(), renameMoveTimeout)
		var unlock func()
		var locked bool
		if isFolderMove {
			unlock, locked = lockRenameMoveCtx(lockCtx)
		} else {
			unlock, locked = lockSemCtx(lockCtx, renameMoveStripe(fileID))
		}
		lockCancel()
		if !locked {
			writeErr(w, http.StatusServiceUnavailable, "Another rename or move is in progress. Try again shortly.")
			return
		}
		defer unlock()
		ctx, cancel := context.WithTimeout(r.Context(), renameMoveTimeout)
		defer cancel()

		// Refresh the metadata snapshot under the lock: the
		// owner scan ran before the lock wait, so name/parents
		// may have changed meanwhile (a concurrent move of
		// this file that finished first). The update and the
		// no-op check are built from this current snapshot.
		current := gdrive.File{Id: fileID}
		if found.File != nil {
			current = *found.File
		}
		metaCtx, metaCancel := context.WithTimeout(ctx, driveCallTimeout)
		fresh, merr := found.Service.Files.Get(fileID).
			Fields("id, name, parents, mimeType, trashed").
			SupportsAllDrives(true).
			Context(metaCtx).Do()
		metaCancel()
		if merr != nil {
			pool.HandleAuthError(found.Stamp, merr)
			if !isOwnerResult(found, fileID, pool) {
				writeErr(w, http.StatusForbidden, "This file is owned by an account outside the storage pool, so it cannot be changed here.")
				return
			}
			log.Printf("Failed to refresh %s before update: %s", logRef(fileID), logErrStatus(merr))
			if driveErrorStatus(merr) == http.StatusNotFound {
				pool.AncestryDelete(fileID)
				pool.MetaDelete(fileID)
				drive.FindCacheDelete(fileID)
			}
			writeErr(w, driveErrorStatus(merr), "Failed to update the file.")
			return
		}
		current = *fresh
		if current.Trashed {
			writeErr(w, http.StatusGone, "File is in the trash. Restore it before renaming or moving.")
			return
		}
		// Fresh (uncached) ancestry for both the file and the
		// destination: a cached verdict must not rename/move a file
		// that has left the archive, or into a folder that has
		// (TOCTOU).
		verdict := pool.CheckWithinArchiveRootFresh(ctx, found.Service, fileID, found.Stamp)
		verdictAt := time.Now()
		if verdict.Trashed {
			writeErr(w, http.StatusGone, "File is in the trash. Restore it before renaming or moving.")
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
		if parentID != "" {
			if status, detail, ok := checkDestFolderFresh(ctx, cfg, pool, found.Service, parentID, found.Stamp); !ok {
				writeErr(w, status, detail)
				return
			}
			// Moving a folder into itself is rejected above; into its own
			// descendant would orphan the subtree, so reject that too.
			// The fresh descendant walk is skipped where it
			// cannot possibly hit: a non-folder has no
			// descendants (a folder's ancestors are folders),
			// and the archive root — already proven an
			// ancestor of this item by the fresh verdict
			// above, and not the item itself — cannot also
			// sit below it. That drops a full fresh ancestry
			// re-walk from the common file-move and
			// move-to-root paths; folder-to-folder moves keep
			// the fresh walk.
			alreadyParent := false
			for _, p := range current.Parents {
				if p == parentID {
					alreadyParent = true
				}
			}
			if !alreadyParent && (current.MimeType == drive.FolderMimeType || current.MimeType == "") && parentID != cfg.RootFolderID() {
				descendant, derr := pool.IsDescendantOrSelfFresh(ctx, found.Service, fileID, parentID, found.Stamp)
				if derr != nil {
					log.Printf("Failed to verify move destination %s: %s", logRef(parentID), logErrStatus(derr))
					writeErr(w, http.StatusBadGateway, "Failed to verify the destination folder.")
					return
				}
				if descendant {
					writeErr(w, http.StatusBadRequest, "A folder cannot be moved into itself or its own subfolder.")
					return
				}
			}
		}

		// No-op rename/move (round 10): the requested name is
		// already the name and/or the destination is already
		// the sole parent — skip the Drive update entirely
		// (authorization checks above still ran). A redundant
		// name is also dropped from a real move's patch.
		nameChange := name != "" && name != current.Name
		parentChange := parentID != "" &&
			!(len(current.Parents) == 1 && current.Parents[0] == parentID)
		if !nameChange && !parentChange {
			// Round 14 low: a no-op inside a deleting tree
			// must not report success — the item is about to
			// be permanently deleted. Fast path when no
			// delete is running (one atomic load).
			if blocked, berr := folderDeleteBlocks(ctx, pool, found.Service, found.Stamp, fileID, parentID); berr != nil {
				writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
				return
			} else if blocked {
				writeErr(w, http.StatusConflict, "That folder is being deleted. Try again shortly.")
				return
			}
			// No-op still clears stale caches (round 11 low):
			// the fresh snapshot just proved current state.
			pool.AncestryDelete(fileID)
			pool.MetaDelete(fileID)
			drive.FindCacheDelete(fileID)
			writeJSON(w, http.StatusOK, filePatchedResponse{
				Status: "success",
				File:   map[string]string{"id": fileID, "name": current.Name},
			})
			return
		}

		// Ancestor-chain registry recheck immediately before
		// the Drive mutation (round 12 H1): a delete of an
		// ancestor tree may have started during the owner
		// lookup / lock wait above; the exact-id check at
		// handler entry cannot see descendants. Round 13 M1:
		// check+mutation atomic against a delete claim
		// registering — the check runs outside mutationGate,
		// is re-run under its read side only if the registry
		// changed since (generation), and the read side is
		// held across the Drive update, so a claim either
		// registered first (409 here) or waits and then
		// enumerates the renamed/moved item in its new place.
		releaseGate, blocked, berr := lockMutationGateChecked(ctx, pool, found.Service, found.Stamp, fileID, parentID)
		if berr != nil {
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		} else if blocked {
			writeErr(w, http.StatusConflict, "That folder is being deleted. Try again shortly.")
			return
		}
		defer releaseGate()
		// Round 35 low: re-verdict inside the gate when
		// the pre-gate verdicts aged queued behind claims
		// (file ancestry + destination), same rule as
		// single-file delete.
		if time.Since(verdictAt) >= deleteVerdictFreshWindow {
			// One walk deadline for both re-verdicts
			// while holding the gate (round 36 low).
			walkCtx, cancelWalk := inGateWalkCtx(ctx)
			defer cancelWalk()
			verdict = pool.CheckWithinArchiveRootFresh(walkCtx, found.Service, fileID, found.Stamp)
			if verdict.Trashed {
				writeErr(w, http.StatusGone, "File is in the trash. Restore it before renaming or moving.")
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
			if parentID != "" {
				if status, detail, ok := checkDestFolderFresh(walkCtx, cfg, pool, found.Service, parentID, found.Stamp); !ok {
					writeErr(w, status, detail)
					return
				}
			}
		}
		patch := &gdrive.File{}
		if nameChange {
			patch.Name = name
		}
		call := found.Service.Files.Update(fileID, patch).Fields("id, name, parents").SupportsAllDrives(true)
		if parentChange {
			call = call.AddParents(parentID)
			// Drop every current parent except the destination so a move does
			// not leave the item shared between two folders.
			var remove []string
			for _, p := range current.Parents {
				if p != parentID {
					remove = append(remove, p)
				}
			}
			if len(remove) > 0 {
				call = call.RemoveParents(strings.Join(remove, ","))
			}
		}

		updateCtx, updateCancel := context.WithTimeout(ctx, driveCallTimeout)
		updated, err := call.Context(updateCtx).Do()
		updateCancel()
		if err != nil {
			pool.HandleAuthError(found.Stamp, err)
			if !isOwnerResult(found, fileID, pool) {
				writeErr(w, http.StatusForbidden, "This file is owned by an account outside the storage pool, so it cannot be changed here.")
				return
			}
			log.Printf("Failed to update %s: %s", logRef(fileID), logErrStatus(err))
			if driveErrorStatus(err) == http.StatusNotFound || isTransientDriveError(err) {
				// Ambiguous/gone: the rename/move may
				// have landed despite the error; cached
				// name/parents/ancestry must not keep
				// serving the pre-update state (round
				// 33 low).
				pool.AncestryDelete(fileID)
				pool.MetaDelete(fileID)
				drive.FindCacheDelete(fileID)
				if parentID != "" {
					pool.MetaDelete(parentID)
				}
			}
			writeErr(w, driveErrorStatus(err), "Failed to update the file.")
			return
		}

		// The name/parents changed: drop every cached verdict for this item.
		pool.AncestryDelete(fileID)
		pool.MetaDelete(fileID)
		drive.FindCacheDelete(fileID)
		log.Printf("Updated %s on account %s", logRef(fileID), logRef(found.Email))
		auditLog(cfg, "rename_move", fileID+" via "+found.Email)
		writeJSON(w, http.StatusOK, filePatchedResponse{
			Status: "success",
			File:   map[string]string{"id": updated.Id, "name": updated.Name},
		})
	})
}

type filePatchedResponse struct {
	Status string            `json:"status"`
	File   map[string]string `json:"file"`
}
