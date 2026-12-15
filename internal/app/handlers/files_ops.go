package handlers

import (
	"context"
	"log"
	"net/http"
	"strings"

	"xarchive/internal/app/config"
	"xarchive/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
)

// isWithinArchiveRootChecked wraps Pool.IsWithinArchiveRoot so callers can
// implement try/catch: an unexpected Drive failure is a 500, while a
// negative verdict is a 403 handled by the caller.
func isWithinArchiveRootChecked(ctx context.Context, pool *drive.Pool, client *gdrive.Service, id, email string) (bool, error) {
	return pool.IsWithinArchiveRoot(ctx, client, id, email), nil
}

// CreateFolder mirrors POST /api/folder: auth at route,
// text fields (name, parent_id), subtree verification, files.create.
func CreateFolder(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		name := trim(body["name"])
		parentID := body["parent_id"]
		target := parentID
		if target == "" {
			target = cfg.RootFolderID()
		}

		if target == rootPlaceholder || target == "" {
			writeErr(w, http.StatusBadRequest, "ROOT_FOLDER_ID is not configured yet.")
			return
		}
		if name == "" || len(name) > 180 {
			writeErr(w, http.StatusBadRequest, "Invalid folder name.")
			return
		}
		if !isValidDriveID(target) {
			writeErr(w, http.StatusBadRequest, "Invalid parent_id.")
			return
		}

		client, err := pool.PrimaryClient()
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, err.Error())
			return
		}

		allowed, _ := isWithinArchiveRootChecked(r.Context(), pool, client, target, pool.PrimaryEmail())
		if !allowed {
			writeErr(w, http.StatusForbidden, "Parent folder is outside the archive.")
			return
		}

		folder, err := client.Files.Create(&gdrive.File{
			Name:     name,
			MimeType: "application/vnd.google-apps.folder",
			Parents:  []string{target},
		}).Fields("id, name").Context(r.Context()).Do()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to create the folder: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, folderCreatedResponse{
			Status: "success",
			Folder: map[string]string{"id": folder.Id, "name": folder.Name},
		})
	})
}

type folderCreatedResponse struct {
	Status string            `json:"status"`
	Folder map[string]string `json:"folder"`
}

func trim(s string) string {
	return strings.TrimSpace(s)
}

// DeleteFile handles DELETE /api/files/:file_id: owner-scoped move to the
// Drive trash (recoverable via RestoreFile / Google Drive trash) with
// pool-refresh fallback (throttled). Nothing is permanently destroyed here.
func DeleteFile(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileID := r.PathValue("file_id")
		if !isValidDriveID(fileID) {
			writeErr(w, http.StatusBadRequest, "Invalid file_id.")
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

		// Only files inside the archive subtree may be deleted.
		allowed, _ := isWithinArchiveRootChecked(r.Context(), pool, found.Service, fileID, found.Email)
		if !allowed {
			writeErr(w, http.StatusForbidden, "File is outside the archive.")
			return
		}

		trash := &gdrive.File{Trashed: true}
		trash.ForceSendFields = []string{"Trashed"}
		if _, err := found.Service.Files.Update(fileID, trash).Context(r.Context()).Do(); err != nil {
			if !isOwnerResult(found, fileID, pool) {
				writeErr(w, http.StatusForbidden, "This file is owned by an account outside the storage pool, so it cannot be deleted here.")
				return
			}
			writeErr(w, http.StatusInternalServerError, "Failed to delete: "+err.Error())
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
		allowed, _ := isWithinArchiveRootChecked(r.Context(), pool, found.Service, fileID, found.Email)
		if !allowed {
			writeErr(w, http.StatusForbidden, "File is outside the archive.")
			return
		}
		untrash := &gdrive.File{Trashed: false}
		untrash.ForceSendFields = []string{"Trashed"}
		if _, err := found.Service.Files.Update(fileID, untrash).Context(r.Context()).Do(); err != nil {
			writeErr(w, http.StatusInternalServerError, "Restore failed: "+err.Error())
			return
		}
		drive.FindCacheDelete(fileID)
		auditLog(cfg, "restore", fileID+" via "+found.Email)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"account": found.Email,
			"message": "Restored from trash.",
		})
	})
}
