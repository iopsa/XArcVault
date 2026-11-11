package handlers

import (
	"log"
	"net/http"
	"strings"

	"archive-go/config"
	"archive-go/drive"

	gdrive "google.golang.org/api/drive/v3"
)

const folderMimeType = "application/vnd.google-apps.folder"

// RenameMoveFile handles PATCH /api/files/:file_id: rename and/or move one item
// inside the archive subtree. Auth is attached at the route.
//
// The target parent must also be inside the archive, and only the owning
// account can change a file (mirrors the delete ownership rule).
func RenameMoveFile(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileID := r.PathValue("file_id")
		if !isValidDriveID(fileID) {
			writeErr(w, http.StatusBadRequest, "file_id tidak valid.")
			return
		}

		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		name := trim(body["name"])
		parentID := trim(body["parent_id"])
		if name == "" && parentID == "" {
			writeErr(w, http.StatusBadRequest, "Name atau parent_id wajib diisi.")
			return
		}
		if name != "" && len(name) > 180 {
			writeErr(w, http.StatusBadRequest, "Nama tidak valid.")
			return
		}
		if parentID != "" {
			if !isValidDriveID(parentID) {
				writeErr(w, http.StatusBadRequest, "parent_id tidak valid.")
				return
			}
			if parentID == fileID {
				writeErr(w, http.StatusBadRequest, "Folder tidak bisa dipindahkan ke dalam dirinya sendiri.")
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
			writeErr(w, http.StatusNotFound, "File tidak ditemukan di pool penyimpanan.")
			return
		}
		if !pool.IsWithinArchiveRoot(r.Context(), found.Service, fileID, found.Email) {
			writeErr(w, http.StatusForbidden, "Berkas di luar arsip.")
			return
		}
		if parentID != "" && !pool.IsWithinArchiveRoot(r.Context(), found.Service, parentID, found.Email) {
			writeErr(w, http.StatusForbidden, "Folder tujuan di luar arsip.")
			return
		}

		patch := &gdrive.File{}
		if name != "" {
			patch.Name = name
		}
		call := found.Service.Files.Update(fileID, patch).Fields("id, name, parents").Context(r.Context())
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

		updated, err := call.Do()
		if err != nil {
			pool.HandleAuthError(found.Email, err)
			if !isOwnerResult(found, fileID, pool) {
				writeErr(w, http.StatusForbidden, "Berkas dimiliki akun di luar storage pool, jadi tidak bisa diubah dari sini.")
				return
			}
			writeErr(w, http.StatusInternalServerError, "Gagal memperbarui berkas: "+err.Error())
			return
		}

		// The name/parents changed: drop every cached verdict for this item.
		pool.AncestryDelete(fileID)
		pool.MetaDelete(fileID)
		drive.FindCacheDelete(fileID)
		log.Printf("Berhasil memperbarui %s pada akun %s", fileID, found.Email)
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
