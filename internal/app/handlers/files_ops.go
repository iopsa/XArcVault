package handlers

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/drive"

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
			log.Printf("Failed to verify destination folder %s: %v", id, err)
			return http.StatusInternalServerError, "Failed to verify the destination folder.", false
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

// driveCallTimeout bounds one Drive mutation call (trash/restore/rename)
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

// folderCreateMu serializes find-or-create so two parallel upload queues
// ensuring the same directory cannot both miss the search and create
// duplicates. It is a 1-slot channel so acquisition can time out: one
// hung Drive call must not block every later folder creation forever
// (the holder's own calls are separately time-bounded below).
var folderCreateMu = make(chan struct{}, 1)

// folderCreateWaitTimeout bounds waiting for the find-or-create slot;
// folderCreateCallTimeout is the SINGLE deadline for the recheck +
// find + create performed while holding it, so one holder can block
// the slot for at most that long in total. Vars so tests can shrink
// them.
var (
	folderCreateWaitTimeout = 30 * time.Second
	folderCreateCallTimeout = 30 * time.Second
)

// acquireFolderCreate takes the find-or-create slot or gives up on
// timeout / caller cancellation. Returns the release function.
func acquireFolderCreate(ctx context.Context) (func(), bool) {
	timer := time.NewTimer(folderCreateWaitTimeout)
	defer timer.Stop()
	select {
	case folderCreateMu <- struct{}{}:
		return func() { <-folderCreateMu }, true
	case <-timer.C:
		return nil, false
	case <-ctx.Done():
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
			pool.ReloadThrottled(r.Context())
		}
		client, stamp, err := pool.PrimaryClientStamped()
		if err != nil {
			log.Printf("CreateFolder: no primary client: %v", err)
			writeErr(w, http.StatusServiceUnavailable, "No Google Drive account is connected yet.")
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

		releaseFolderCreate, ok := acquireFolderCreate(r.Context())
		if !ok {
			// Distinct code + Retry-After so the panel retries this
			// transient busy state (find-or-create is idempotent)
			// instead of failing the upload/manual creation; other
			// 503s (no account connected) are not retried.
			w.Header().Set("Retry-After", "5")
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
			log.Printf("CreateFolder: no primary client after slot acquire: %v", err)
			writeErr(w, http.StatusServiceUnavailable, "No Google Drive account is connected yet.")
			return
		}
		if status, detail, ok := checkDestFolderFresh(callCtx, cfg, pool, client, target, stamp); !ok {
			if status == http.StatusForbidden {
				detail = "Parent folder is outside the archive."
			}
			writeErr(w, status, detail)
			return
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
			Context(callCtx).Do()
		if err != nil {
			pool.HandleAuthError(stamp, err)
			log.Printf("Failed to search for existing folder %q: %v", name, err)
			writeErr(w, http.StatusInternalServerError, "Failed to create the folder.")
			return
		}
		for _, f := range existing.Files {
			if f != nil && f.Id != "" {
				writeJSON(w, http.StatusOK, folderCreatedResponse{
					Status:   "success",
					Folder:   map[string]string{"id": f.Id, "name": f.Name},
					Existing: true,
				})
				return
			}
		}

		folder, err := client.Files.Create(&gdrive.File{
			Name:     name,
			MimeType: drive.FolderMimeType,
			Parents:  []string{target},
		}).Fields("id, name").Context(callCtx).Do()
		if err != nil {
			pool.HandleAuthError(stamp, err)
			log.Printf("Failed to create folder %q: %v", name, err)
			writeErr(w, http.StatusInternalServerError, "Failed to create the folder.")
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

// DeleteFile handles DELETE /api/files/:file_id: owner-scoped move to the
// Drive trash (recoverable via RestoreFile / Google Drive trash) with
// pool-refresh fallback (throttled). Nothing is permanently destroyed here.
// The archive root and already-trashed items (or items under a trashed
// ancestor) are rejected; restore is the way back for those.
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

		found := pool.FindFileOwner(r.Context(), fileID)
		if found == nil {
			// Fallback: maybe a new account was connected meanwhile.
			// Throttled to prevent quota amplification.
			if pool.ReloadThrottled(r.Context()) {
				found = pool.FindFileOwner(r.Context(), fileID)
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
		// file moved out of the archive since be trashed (TOCTOU).
		verdict := pool.CheckWithinArchiveRootFresh(r.Context(), found.Service, fileID, found.Stamp)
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

		// Permanent delete (user decision 2026-12-18): quota is
		// freed immediately instead of after the 30-day trash
		// retention. No undo — the confirm dialog says so.
		delCtx, delCancel := context.WithTimeout(r.Context(), driveCallTimeout)
		err := found.Service.Files.Delete(fileID).Context(delCtx).Do()
		delCancel()
		if err != nil {
			pool.HandleAuthError(found.Stamp, err)
			if !isOwnerResult(found, fileID, pool) {
				writeErr(w, http.StatusForbidden, "This file is owned by an account outside the storage pool, so it cannot be deleted here.")
				return
			}
			log.Printf("Failed to delete %s: %v", fileID, err)
			writeErr(w, driveErrorStatus(err), "Failed to delete the file.")
			return
		}

		pool.AncestryDelete(fileID)
		pool.MetaDelete(fileID)
		drive.FindCacheDelete(fileID)
		log.Printf("Permanently deleted %s on account %s", fileID, found.Email)
		auditLog(cfg, "delete", fileID+" via "+found.Email)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"account": found.Email,
			"message": "Deleted permanently. Storage quota freed.",
		})
	})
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
		if found == nil && pool.ReloadThrottled(r.Context()) {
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
		verdict := pool.CheckWithinArchiveRootAllowTrashed(r.Context(), found.Service, fileID, found.Stamp)
		if verdict.Uncertain {
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		}
		if !verdict.Allowed {
			writeErr(w, http.StatusForbidden, "File is outside the archive.")
			return
		}
		untrash := &gdrive.File{Trashed: false}
		untrash.ForceSendFields = []string{"Trashed"}
		untrashCtx, untrashCancel := context.WithTimeout(r.Context(), driveCallTimeout)
		_, err := found.Service.Files.Update(fileID, untrash).Context(untrashCtx).Do()
		untrashCancel()
		if err != nil {
			pool.HandleAuthError(found.Stamp, err)
			if !isOwnerResult(found, fileID, pool) {
				writeErr(w, http.StatusForbidden, "This file is owned by an account outside the storage pool, so it cannot be restored here.")
				return
			}
			log.Printf("Failed to restore %s: %v", fileID, err)
			// 404/403 stay distinguishable; upstream faults are
			// 502, not a generic 500 (L14).
			writeErr(w, driveErrorStatus(err), "Restore failed.")
			return
		}
		pool.AncestryDelete(fileID)
		pool.MetaDelete(fileID)
		drive.FindCacheDelete(fileID)
		auditLog(cfg, "restore", fileID+" via "+found.Email)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"account": found.Email,
			"message": "Restored from trash.",
		})
	})
}
