package handlers

import (
	"context"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/drive"
)

// downloadIdleTimeout bounds a stall (no chunk from Google, or a client not
// draining) during a download; steady progress resets it, so large files
// are unaffected.
const downloadIdleTimeout = 60 * time.Second

// textPreviewCapBytes caps inline text previews: the panel only renders the
// first ~200k characters, so streaming a multi-GB text file is waste.
const textPreviewCapBytes = 256 << 10

// Download mirrors GET /api/download/:file_id: locate
// the file in the pool, verify the archive subtree, then stream Google's
// media response to the client with 206/partial-content support.
//
// Improvement over the original Node version: pool scan runs in parallel and the lookup is
// TTL-cached, so repeatable range requests (video seeking) stop re-scanning
// every account on each request.
func Download(cfg *config.Config, pool *drive.Pool) http.Handler {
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
		if pool.Size() == 0 {
			writeErr(w, http.StatusServiceUnavailable, "No Google Drive account is connected.")
			return
		}

		found := pool.FindFile(r.Context(), fileID)
		if found == nil {
			// Fallback: refresh pool (throttled) and retry — mirrors 1174-1180.
			if pool.ReloadThrottled(r.Context()) {
				log.Printf("File not found. Reloading the Google Drive pool from config...")
				found = pool.FindFile(r.Context(), fileID)
			}
		}
		if found == nil {
			writeErr(w, http.StatusNotFound, "File not found on any connected Google Drive account.")
			return
		}
		if found.File != nil && found.File.Trashed {
			writeErr(w, http.StatusGone, "File is in the trash.")
			return
		}
		if found.File != nil && found.File.MimeType == drive.FolderMimeType {
			writeErr(w, http.StatusBadRequest, "Folders cannot be downloaded.")
			return
		}

		// Only files inside the archive subtree may be downloaded, and a
		// trashed ancestor blocks the download just like a trashed file.
		verdict := pool.CheckWithinArchiveRoot(r.Context(), found.Service, fileID, found.Stamp)
		if verdict.Trashed {
			writeErr(w, http.StatusGone, "File is in the trash.")
			return
		}
		if !verdict.Allowed {
			writeErr(w, http.StatusForbidden, "File is outside the archive.")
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
			writeErr(w, http.StatusRequestedRangeNotSatisfiable, "Invalid range.")
			return
		}
		// Inline text preview without an explicit range: serve only the
		// first chunk the panel can render, as a proper 206.
		inline := r.URL.Query().Get("inline") == "1"
		if inline && !present && totalSize > textPreviewCapBytes && isTextPreviewMime(mimeType) {
			rng = byteRange{start: 0, end: textPreviewCapBytes - 1}
			present = true
		}

		disposition := contentDisposition(filename)
		if inline {
			// Preview mode: let the browser render it in the panel.
			disposition = "inline" + disposition[len("attachment"):]
		}
		status := http.StatusOK
		headers := map[string]string{
			"Content-Disposition": disposition,
			"Accept-Ranges":       "bytes",
			"Content-Type":        mimeType,
		}
		var expectedLen int64 = -1
		call := found.Service.Files.Get(fileID).Context(ctx)
		if present {
			status = http.StatusPartialContent
			expectedLen = rng.end - rng.start + 1
			headers["Content-Range"] = "bytes " + strconv.FormatInt(rng.start, 10) + "-" + strconv.FormatInt(rng.end, 10) + "/" + strconv.FormatInt(totalSize, 10)
			headers["Content-Length"] = strconv.FormatInt(expectedLen, 10)
			call.Header().Set("Range", "bytes="+strconv.FormatInt(rng.start, 10)+"-"+strconv.FormatInt(rng.end, 10))
		} else if totalSize > 0 {
			expectedLen = totalSize
			headers["Content-Length"] = strconv.FormatInt(totalSize, 10)
		} else if totalSize == 0 {
			expectedLen = 0
			headers["Content-Length"] = "0"
		}

		// Bound time-to-first-byte: the idle copy deadline only starts
		// once headers arrive, so a hung upstream initiation must not
		// pin the handler (client disconnect also cancels via ctx).
		initTimer := time.AfterFunc(downloadIdleTimeout, cancel)
		resp, err := call.Download()
		initTimer.Stop()
		if err != nil {
			pool.HandleAuthError(found.Stamp, err)
			// Ticket holders are not necessarily the admin: never relay
			// Google's error text (or anything path-like) verbatim.
			log.Printf("Failed to download file %s: %v", fileID, err)
			writeErr(w, http.StatusBadGateway, "Failed to download the file.")
			return
		}
		upstreamBody := resp.Body
		defer func() {
			_ = upstreamBody.Close()
		}()

		// Verify the upstream answer matches what we are about to promise
		// the client (status + length) BEFORE WriteHeader: a 200 where a
		// 206 was promised, or a mismatched Content-Length, would corrupt
		// range clients and hang keep-alive connections.
		if resp.StatusCode != status {
			log.Printf("Download %s: upstream status %d, expected %d", fileID, resp.StatusCode, status)
			writeErr(w, http.StatusBadGateway, "Failed to download the file.")
			return
		}
		if expectedLen >= 0 && resp.ContentLength >= 0 && resp.ContentLength != expectedLen {
			log.Printf("Download %s: upstream Content-Length %d, expected %d", fileID, resp.ContentLength, expectedLen)
			writeErr(w, http.StatusBadGateway, "Failed to download the file.")
			return
		}
		if expectedLen >= 0 {
			// Stream exactly the promised bytes even if upstream sends more.
			resp.Body = io.NopCloser(io.LimitReader(resp.Body, expectedLen))
		}

		for k, v := range headers {
			w.Header().Set(k, v)
		}
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(downloadIdleTimeout))
		w.WriteHeader(status)

		copied, err := copyIdleProgress(w, resp.Body, downloadIdleTimeout, func() {
			_ = rc.SetWriteDeadline(time.Now().Add(downloadIdleTimeout))
		})
		if err == nil && expectedLen >= 0 && copied < expectedLen {
			// Upstream ended early despite promising expectedLen bytes
			// (headers already sent): treat as a mid-stream failure so
			// the connection is destroyed instead of the client hanging
			// on the missing tail or accepting a truncated file.
			err = errShortBody
			log.Printf("Download %s: short body %d of %d bytes", fileID, copied, expectedLen)
		}
		if err != nil {
			// Mid-stream error, idle stall, or client disconnect: destroy
			// the response the way res.destroy() did in the original Node
			// version, and cancel the upstream fetch.
			cancel()
			_ = upstreamBody.Close()
			log.Printf("Download %s interrupted: %v", fileID, err)
			// Flush what was already written first, so the client sees
			// the headers/partial body and then a truncation error
			// rather than a bare connection reset.
			_ = rc.Flush()
			_ = rc.SetWriteDeadline(pastDeadline())
			return
		}
		_ = rc.SetWriteDeadline(time.Time{})
	})
}

// isTextPreviewMime reports whether an inline preview of this type is
// rendered as text by the panel (and therefore safe to cap).
func isTextPreviewMime(mimeType string) bool {
	mt := strings.ToLower(strings.TrimSpace(strings.Split(mimeType, ";")[0]))
	return strings.HasPrefix(mt, "text/") ||
		mt == "application/json" ||
		mt == "application/xml" ||
		mt == "application/javascript"
}

func pastDeadline() time.Time { return time.Unix(1, 0) }
