package handlers

import (
	"context"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/drive"
)

// Download mirrors GET /api/download/:file_id (server.js:1161-1248): locate
// the file in the pool, verify the archive subtree, then stream Google's
// media response to the client with 206/partial-content support.
//
// Improvement over server.js: pool scan runs in parallel and the lookup is
// TTL-cached, so repeatable range requests (video seeking) stop re-scanning
// every account on each request.
func Download(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileID := r.PathValue("file_id")
		if !isValidDriveID(fileID) {
			writeErr(w, http.StatusBadRequest, "file_id tidak valid.")
			return
		}
		if pool.Size() == 0 {
			writeErr(w, http.StatusServiceUnavailable, "Tidak ada akun Google Drive terhubung.")
			return
		}

		found := pool.FindFile(r.Context(), fileID)
		if found == nil {
			// Fallback: refresh pool (throttled) and retry — mirrors 1174-1180.
			if pool.ReloadThrottled(r.Context()) {
				log.Printf("Berkas tidak ditemukan. Memuat ulang pool akun Google Drive dari config...")
				found = pool.FindFile(r.Context(), fileID)
			}
		}
		if found == nil {
			writeErr(w, http.StatusNotFound, "File tidak ditemukan di seluruh akun Google Drive terhubung.")
			return
		}

		// Only files inside the archive subtree may be downloaded.
		if !pool.IsWithinArchiveRoot(r.Context(), found.Service, fileID, found.Email) {
			writeErr(w, http.StatusForbidden, "Berkas di luar arsip.")
			return
		}

		filename := found.File.Name
		if filename == "" {
			filename = "download"
		}
		mimeType := found.File.MimeType
		if mimeType == "" {
			mimeType = "application/octet-stream"
		}
		totalSize := found.File.Size

		// Callers can long-poll ranges; cancel upstream when the client leaves.
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()

		rng, present, invalid := parseRange(r.Header.Get("Range"), totalSize)
		if invalid {
			w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(totalSize, 10))
			writeErr(w, http.StatusRequestedRangeNotSatisfiable, "Range tidak valid.")
			return
		}

		status := http.StatusOK
		headers := map[string]string{
			"Content-Disposition": contentDisposition(filename),
			"Accept-Ranges":       "bytes",
			"Content-Type":        mimeType,
		}
		call := found.Service.Files.Get(fileID).Context(ctx)
		if present {
			status = http.StatusPartialContent
			headers["Content-Range"] = "bytes " + strconv.FormatInt(rng.start, 10) + "-" + strconv.FormatInt(rng.end, 10) + "/" + strconv.FormatInt(totalSize, 10)
			headers["Content-Length"] = strconv.FormatInt(rng.end-rng.start+1, 10)
			call.Header().Set("Range", "bytes="+strconv.FormatInt(rng.start, 10)+"-"+strconv.FormatInt(rng.end, 10))
		} else if totalSize > 0 {
			headers["Content-Length"] = strconv.FormatInt(totalSize, 10)
		}

		resp, err := call.Download()
		if err != nil {
			pool.HandleAuthError(found.Email, err)
			log.Printf("Gagal mengunduh file %s: %v", fileID, err)
			writeErr(w, http.StatusInternalServerError, "Gagal mengunduh file: "+err.Error())
			return
		}
		defer func() {
			_ = resp.Body.Close()
		}()

		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)

		if _, err := io.Copy(w, resp.Body); err != nil {
			// Mid-stream error (Google side or client disconnect): destroy the
			// response the way res.destroy() did in server.js.
			if rc := http.NewResponseController(w); rc != nil {
				_ = rc.SetWriteDeadline(pastDeadline())
			}
			return
		}
	})
}

func pastDeadline() time.Time { return time.Unix(1, 0) }
