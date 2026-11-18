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
// mirror server.js try/catch: an unexpected Drive failure is a 500, while a
// negative verdict is a 403 handled by the caller.
func isWithinArchiveRootChecked(ctx context.Context, pool *drive.Pool, client *gdrive.Service, id, email string) (bool, error) {
	return pool.IsWithinArchiveRoot(ctx, client, id, email), nil
}

// CreateFolder mirrors POST /api/folder (server.js:995-1042): auth at route,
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
			writeErr(w, http.StatusBadRequest, "ROOT_FOLDER_ID belum dikonfigurasi.")
			return
		}
		if name == "" || len(name) > 180 {
			writeErr(w, http.StatusBadRequest, "Nama folder tidak valid.")
			return
		}
		if !isValidDriveID(target) {
			writeErr(w, http.StatusBadRequest, "parent_id tidak valid.")
			return
		}

		client, err := pool.PrimaryClient()
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, err.Error())
			return
		}

		allowed, _ := isWithinArchiveRootChecked(r.Context(), pool, client, target, pool.PrimaryEmail())
		if !allowed {
			writeErr(w, http.StatusForbidden, "Folder induk di luar arsip.")
			return
		}

		folder, err := client.Files.Create(&gdrive.File{
			Name:     name,
			MimeType: "application/vnd.google-apps.folder",
			Parents:  []string{target},
		}).Fields("id, name").Context(r.Context()).Do()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Gagal membuat folder: "+err.Error())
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

// DeleteFile mirrors DELETE /api/files/:file_id (server.js:1045-1089):
// owner-scoped permanent delete with pool-refresh fallback (throttled).
func DeleteFile(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileID := r.PathValue("file_id")
		if !isValidDriveID(fileID) {
			writeErr(w, http.StatusBadRequest, "file_id tidak valid.")
			return
		}

		found := pool.FindFileOwner(r.Context(), fileID)
		if found == nil {
			// Fallback: maybe a new account was connected meanwhile.
			// Throttled to prevent quota amplification (server.js:1052-1061).
			if pool.ReloadThrottled(r.Context()) {
				found = pool.FindFileOwner(r.Context(), fileID)
			}
		}
		if found == nil {
			writeErr(w, http.StatusNotFound, "File tidak ditemukan di pool penyimpanan.")
			return
		}

		// Only files inside the archive subtree may be deleted.
		allowed, _ := isWithinArchiveRootChecked(r.Context(), pool, found.Service, fileID, found.Email)
		if !allowed {
			writeErr(w, http.StatusForbidden, "Berkas di luar arsip.")
			return
		}

		if err := found.Service.Files.Delete(fileID).Context(r.Context()).Do(); err != nil {
			if !isOwnerResult(found, fileID, pool) {
				writeErr(w, http.StatusForbidden, "Berkas dimiliki akun di luar storage pool, jadi tidak bisa dihapus dari sini.")
				return
			}
			writeErr(w, http.StatusInternalServerError, "Gagal menghapus: "+err.Error())
			return
		}

		pool.AncestryDelete(fileID)
		pool.MetaDelete(fileID)
		drive.FindCacheDelete(fileID)
		log.Printf("Berhasil menghapus %s dari akun %s", fileID, found.Email)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"account": found.Email,
			"message": "File/Folder berhasil dihapus secara permanen",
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
