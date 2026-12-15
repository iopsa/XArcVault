package handlers

import (
	"context"
	"log"
	"net/http"
	"strings"
	"sync"

	"xarchive/internal/app/config"
	"xarchive/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
)

// checkDestFolder verifies a destination/parent folder: inside the archive
// subtree, not trashed (itself or via an ancestor), and actually a folder.
// The configured root skips the mimeType probe (it is a folder by
// configuration, and some pooled accounts cannot read the root node itself).
// Returns (status, detail, ok); detail is client-safe.
func checkDestFolder(ctx context.Context, cfg *config.Config, pool *drive.Pool, svc *gdrive.Service, id, email string) (int, string, bool) {
	verdict := pool.CheckWithinArchiveRoot(ctx, svc, id, email)
	if verdict.Trashed {
		return http.StatusGone, "Destination folder is in the trash.", false
	}
	if !verdict.Allowed {
		return http.StatusForbidden, "Destination folder is outside the archive.", false
	}
	if id != cfg.RootFolderID() {
		info, err := pool.NodeInfo(ctx, svc, id, email)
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

// folderCreateMu serializes find-or-create so two parallel upload queues
// ensuring the same directory cannot both miss the search and create
// duplicates.
var folderCreateMu sync.Mutex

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

		client, err := pool.PrimaryClient()
		if err != nil {
			log.Printf("CreateFolder: no primary client: %v", err)
			writeErr(w, http.StatusServiceUnavailable, "No Google Drive account is connected yet.")
			return
		}

		if status, detail, ok := checkDestFolder(r.Context(), cfg, pool, client, target, pool.PrimaryEmail()); !ok {
			// Keep the historical wording for the outside-archive case.
			if status == http.StatusForbidden {
				detail = "Parent folder is outside the archive."
			}
			writeErr(w, status, detail)
			return
		}

		folderCreateMu.Lock()
		defer folderCreateMu.Unlock()

		// Find first: an existing same-name folder under this parent wins.
		query := "'" + escapeDriveQueryValue(target) + "' in parents" +
			" and name = '" + escapeDriveQueryValue(name) + "'" +
			" and mimeType = '" + drive.FolderMimeType + "' and trashed = false"
		existing, err := client.Files.List().
			Q(query).
			PageSize(10).
			Fields("files(id, name)").
			OrderBy("createdTime").
			Context(r.Context()).Do()
		if err != nil {
			pool.HandleAuthError(pool.PrimaryEmail(), err)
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
		}).Fields("id, name").Context(r.Context()).Do()
		if err != nil {
			pool.HandleAuthError(pool.PrimaryEmail(), err)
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
			writeErr(w, http.StatusNotFound, "File not found in the storage pool.")
			return
		}
		if found.File != nil && found.File.Trashed {
			writeErr(w, http.StatusGone, "File is already in the trash.")
			return
		}

		// Only files inside the archive subtree may be deleted.
		verdict := pool.CheckWithinArchiveRoot(r.Context(), found.Service, fileID, found.Email)
		if verdict.Trashed {
			writeErr(w, http.StatusGone, "File is in the trash.")
			return
		}
		if !verdict.Allowed {
			writeErr(w, http.StatusForbidden, "File is outside the archive.")
			return
		}

		trash := &gdrive.File{Trashed: true}
		trash.ForceSendFields = []string{"Trashed"}
		if _, err := found.Service.Files.Update(fileID, trash).Context(r.Context()).Do(); err != nil {
			pool.HandleAuthError(found.Email, err)
			if !isOwnerResult(found, fileID, pool) {
				writeErr(w, http.StatusForbidden, "This file is owned by an account outside the storage pool, so it cannot be deleted here.")
				return
			}
			log.Printf("Failed to trash %s: %v", fileID, err)
			writeErr(w, http.StatusInternalServerError, "Failed to delete the file.")
			return
		}

		pool.AncestryDelete(fileID)
		pool.MetaDelete(fileID)
		drive.FindCacheDelete(fileID)
		log.Printf("Moved %s to trash on account %s", fileID, found.Email)
		auditLog(cfg, "delete", fileID+" via "+found.Email)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"account": found.Email,
			"message": "Moved to trash. It can be restored from here or Google Drive.",
		})
	})
}

// isOwnerResult detects the non-owner fallback case: the returned client is
// merely a viewer, and the actual owner email (if any) is outside the pool.
func isOwnerResult(found *drive.Found, fileID string, pool *drive.Pool) bool {
	if found.File == nil || len(found.File.Owners) == 0 || found.File.Owners[0] == nil {
		return true
	}
	owner := found.File.Owners[0].EmailAddress
	if owner != "" && owner == found.Email {
		return true
	}
	return false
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
			writeErr(w, http.StatusNotFound, "File not found in the storage pool.")
			return
		}
		if !pool.IsWithinArchiveRootAllowTrashed(r.Context(), found.Service, fileID, found.Email) {
			writeErr(w, http.StatusForbidden, "File is outside the archive.")
			return
		}
		untrash := &gdrive.File{Trashed: false}
		untrash.ForceSendFields = []string{"Trashed"}
		if _, err := found.Service.Files.Update(fileID, untrash).Context(r.Context()).Do(); err != nil {
			pool.HandleAuthError(found.Email, err)
			log.Printf("Failed to restore %s: %v", fileID, err)
			writeErr(w, http.StatusInternalServerError, "Restore failed.")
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
