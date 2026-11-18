package handlers

import (
	"net/http"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/crypto"
)

// DownloadTicket mirrors POST /api/download/:file_id/ticket (server.js:1130-1142):
// a 60s JWT bound to this single file (scope=download, fileId).
func DownloadTicket(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileID := r.PathValue("file_id")
		if !isValidDriveID(fileID) {
			writeErr(w, http.StatusBadRequest, "file_id tidak valid.")
			return
		}
		ticket, err := crypto.SignDownloadTicket(cfg.SecretKey(), fileID, 60*time.Second)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"ticket": ticket})
	})
}
