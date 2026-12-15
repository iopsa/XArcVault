package handlers

import (
	"log"
	"net/http"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/crypto"
)

// DownloadTicket mirrors POST /api/download/:file_id/ticket:
// a 60s JWT bound to this single file (scope=download, fileId).
func DownloadTicket(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileID := r.PathValue("file_id")
		if !isValidDriveID(fileID) {
			writeErr(w, http.StatusBadRequest, "Invalid file_id.")
			return
		}
		if fileID == cfg.RootFolderID() {
			writeErr(w, http.StatusForbidden, "The archive root folder cannot be downloaded.")
			return
		}
		ticket, err := crypto.SignDownloadTicket(cfg.SecretKey(), fileID, 60*time.Second)
		if err != nil {
			log.Printf("Failed to sign download ticket: %v", err)
			writeErr(w, http.StatusInternalServerError, "Failed to create the download ticket.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"ticket": ticket})
	})
}
