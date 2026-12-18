package handlers

import (
	"context"
	"log"
	"net/http"
	"strings"
	"time"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
)

// renameMoveMu serializes rename/move operations (L15). A move reads
// the file's current parents and then issues addParents+removeParents
// for that snapshot; two concurrent moves of the same file could each
// remove only the parents they saw and leave the file in two folders.
// A single global mutex (rather than per-file locks) also closes the
// cross-file race of moving folder A into B while B moves into A.
// Renames are rare, panel-driven operations, so serializing them all
// costs nothing in practice; each holder is bounded by the Drive call
// timeouts below.
// renameMoveSem is renameMoveMu as a 1-slot channel so lock
// acquisition can time out / respect request cancellation
// instead of queueing unboundedly behind a slow holder.
var renameMoveSem = make(chan struct{}, 1)

// renameMoveTimeout bounds the whole rename/move operation
// (lock wait + owner lookup + fresh ancestry walks + update):
// the sequential fresh walks previously stacked per-call
// timeouts with no overall deadline while holding the lock.
const renameMoveTimeout = 90 * time.Second

// lockRenameMove takes the rename/move lock and returns its
// release function.
func lockRenameMove() func() {
	renameMoveSem <- struct{}{}
	return func() { <-renameMoveSem }
}

// lockRenameMoveCtx is lockRenameMove bounded by ctx: ok=false
// when ctx ends first (nothing held).
func lockRenameMoveCtx(ctx context.Context) (func(), bool) {
	select {
	case renameMoveSem <- struct{}{}:
		return func() { <-renameMoveSem }, true
	case <-ctx.Done():
		return nil, false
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

		// Separate budgets for lock wait and the operation
		// itself: sharing one deadline meant acquiring the lock
		// at second ~89 left the walks/update no time and
		// answered a misleading 404. The holder is bounded by
		// its own operation budget, so the wait is bounded too.
		lockCtx, lockCancel := context.WithTimeout(r.Context(), renameMoveTimeout)
		unlock, locked := lockRenameMoveCtx(lockCtx)
		lockCancel()
		if !locked {
			writeErr(w, http.StatusServiceUnavailable, "Another rename or move is in progress. Try again shortly.")
			return
		}
		defer unlock()
		ctx, cancel := context.WithTimeout(r.Context(), renameMoveTimeout)
		defer cancel()

		found := pool.FindFileOwner(ctx, fileID)
		if found == nil {
			// Fallback: a new account may have been connected meanwhile.
			if pool.ReloadThrottled(ctx) {
				found = pool.FindFileOwner(ctx, fileID)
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
			writeErr(w, http.StatusGone, "File is in the trash. Restore it before renaming or moving.")
			return
		}
		// Fresh (uncached) ancestry for both the file and the
		// destination: a cached verdict must not rename/move a file
		// that has left the archive, or into a folder that has
		// (TOCTOU).
		verdict := pool.CheckWithinArchiveRootFresh(ctx, found.Service, fileID, found.Stamp)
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
			if (found.File == nil || found.File.MimeType == drive.FolderMimeType) && parentID != cfg.RootFolderID() {
				descendant, derr := pool.IsDescendantOrSelfFresh(ctx, found.Service, fileID, parentID, found.Stamp)
				if derr != nil {
					log.Printf("Failed to verify move destination %s: %v", parentID, derr)
					writeErr(w, http.StatusInternalServerError, "Failed to verify the destination folder.")
					return
				}
				if descendant {
					writeErr(w, http.StatusBadRequest, "A folder cannot be moved into itself or its own subfolder.")
					return
				}
			}
		}

		patch := &gdrive.File{}
		if name != "" {
			patch.Name = name
		}
		call := found.Service.Files.Update(fileID, patch).Fields("id, name, parents")
		if parentID != "" {
			call = call.AddParents(parentID)
			// Drop every current parent except the destination so a move does
			// not leave the item shared between two folders.
			var remove []string
			for _, p := range found.File.Parents {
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
			log.Printf("Failed to update %s: %v", fileID, err)
			writeErr(w, driveErrorStatus(err), "Failed to update the file.")
			return
		}

		// The name/parents changed: drop every cached verdict for this item.
		pool.AncestryDelete(fileID)
		pool.MetaDelete(fileID)
		drive.FindCacheDelete(fileID)
		log.Printf("Updated %s on account %s", fileID, found.Email)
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
