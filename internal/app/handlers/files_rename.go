package handlers

import (
	"context"
	"log"
	"net/http"
	"strings"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
)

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

		found := pool.FindFileOwner(r.Context(), fileID)
		if found == nil {
			// Fallback: a new account may have been connected meanwhile.
			if pool.ReloadThrottled(r.Context()) {
				found = pool.FindFileOwner(r.Context(), fileID)
			}
		}
		if found == nil {
			writeErr(w, http.StatusNotFound, "File not found in the storage pool.")
			return
		}
		if found.File != nil && found.File.Trashed {
			writeErr(w, http.StatusGone, "File is in the trash. Restore it before renaming or moving.")
			return
		}
		verdict := pool.CheckWithinArchiveRoot(r.Context(), found.Service, fileID, found.Stamp)
		if verdict.Trashed {
			writeErr(w, http.StatusGone, "File is in the trash. Restore it before renaming or moving.")
			return
		}
		if !verdict.Allowed {
			writeErr(w, http.StatusForbidden, "File is outside the archive.")
			return
		}
		if parentID != "" {
			if status, detail, ok := checkDestFolder(r.Context(), cfg, pool, found.Service, parentID, found.Stamp); !ok {
				writeErr(w, status, detail)
				return
			}
			// Moving a folder into itself is rejected above; into its own
			// descendant would orphan the subtree, so reject that too.
			descendant, derr := pool.IsDescendantOrSelf(r.Context(), found.Service, fileID, parentID, found.Stamp)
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

		updateCtx, updateCancel := context.WithTimeout(r.Context(), driveCallTimeout)
		updated, err := call.Context(updateCtx).Do()
		updateCancel()
		if err != nil {
			pool.HandleAuthError(found.Stamp, err)
			if !isOwnerResult(found, fileID, pool) {
				writeErr(w, http.StatusForbidden, "This file is owned by an account outside the storage pool, so it cannot be changed here.")
				return
			}
			log.Printf("Failed to update %s: %v", fileID, err)
			writeErr(w, http.StatusInternalServerError, "Failed to update the file.")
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
