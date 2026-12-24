package handlers

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/googleapi"
)

// downloadIdleTimeout bounds a stall (no chunk from Google, or a client not
// draining) during a download; steady progress resets it, so large files
// are unaffected.
const downloadIdleTimeout = 60 * time.Second

// downloadPeekTotalTimeout caps the WHOLE first-chunk
// peek (round 36 medium): the idle timer resets on
// every byte, so a 1-byte-per-59s drip could hold the
// peek (and the download slot + handler) for the full
// 32KiB buffer at drip rate. A var so tests can
// shrink it.
var downloadPeekTotalTimeout = 3 * time.Minute

// downloadPeekBufPool recycles the 32KiB first-chunk peek
// buffer (round 34 low).
var downloadPeekBufPool = sync.Pool{
	New: func() interface{} {
		buf := make([]byte, 32<<10)
		return &buf
	},
}

// textPreviewCapBytes caps inline text previews: the panel only renders the
// first ~200k characters, so streaming a multi-GB text file is waste.
const textPreviewCapBytes = 256 << 10

// Download streaming concurrency cap (round 9 M11): each stream
// pins a handler goroutine, an upstream Drive connection and
// copy buffers for as long as the client drains; the rate
// limiter bounds request RATE, not concurrent streams, so a
// burst of slow clients could pin unbounded streams. HEAD and
// error paths never take a slot (acquired only once the file is
// resolved and about to stream).
const downloadMaxConcurrent = 8

var downloadSem = make(chan struct{}, downloadMaxConcurrent)

// downloadSlotWait bounds waiting for a streaming slot before
// answering 503: short, so a burst of range seeks that briefly
// exceeds the cap queues instead of failing, but a saturated
// pool sheds load promptly. A var so tests can shrink it.
var downloadSlotWait = 5 * time.Second

// acquireDownloadSlot takes a streaming slot, honouring ctx
// while waiting. ok=false means no slot (wait expired or ctx
// done); the caller answers 503 unless the client already left.
func acquireDownloadSlot(ctx context.Context) (release func(), ok bool) {
	timer := time.NewTimer(downloadSlotWait)
	defer timer.Stop()
	select {
	case downloadSem <- struct{}{}:
		return func() { <-downloadSem }, true
	case <-timer.C:
		return nil, false
	case <-ctx.Done():
		return nil, false
	}
}

// shortcutMimeType is a Drive shortcut: no media of its own, it points
// at a target file via shortcutDetails.
const shortcutMimeType = "application/vnd.google-apps.shortcut"

// Shortcut resolution cache (round 10): range seeks against a
// shortcut previously re-ran the whole resolution chain
// (shortcutDetails Get + target Get per hop) on every request.
// The resolved target id + metadata snapshot is cached briefly,
// keyed by pool + grant stamp + archive root + shortcut id, so
// a reconnect, root change, or different pool can never serve a
// stale resolution. Ancestry is NOT cached here: every hit
// still re-verifies the target FRESH against the archive
// subtree before streaming, exactly like an uncached hop, and a
// failed verdict evicts the entry. Bounded FIFO.
var shortcutCacheTTL = 15 * time.Second

const shortcutCacheMaxEntries = 128

type shortcutCacheKey struct {
	pool  *drive.Pool
	stamp drive.HealthStamp
	root  string
	id    string
}

type shortcutCacheEntry struct {
	downloadID string
	file       gdrive.File
	expires    time.Time
	// gen identifies this exact put (round 14): eviction by a
	// request that read an older entry must not remove a
	// fresher re-resolution stored under the same key while
	// that request was still streaming.
	gen uint64
}

var shortcutCache = struct {
	sync.Mutex
	entries map[shortcutCacheKey]shortcutCacheEntry
	order   []shortcutCacheKey
	// nextGen is monotonic for the process lifetime (never
	// reset by clearShortcutCache) so a stale gen can never
	// alias a later entry.
	nextGen uint64
}{entries: map[shortcutCacheKey]shortcutCacheEntry{}}

// shortcutCacheRemoveFromOrderLocked drops every occurrence of
// key from the FIFO order slice. Caller holds the lock. The
// slice is bounded by shortcutCacheMaxEntries, so the scan is
// trivially cheap. Every removal path (expiry, explicit delete,
// re-put) must go through here: previously expiry/delete left
// the key in order and the next put appended a duplicate, so
// order grew without bound across expire/re-put cycles of the
// same shortcut (round 11) while entries stayed capped.
func shortcutCacheRemoveFromOrderLocked(key shortcutCacheKey) {
	order := shortcutCache.order[:0]
	for _, k := range shortcutCache.order {
		if k != key {
			order = append(order, k)
		}
	}
	// Zero the tail so dropped keys (pool pointers) are not
	// retained by the backing array.
	for i := len(order); i < len(shortcutCache.order); i++ {
		shortcutCache.order[i] = shortcutCacheKey{}
	}
	shortcutCache.order = order
}

func shortcutCacheGet(key shortcutCacheKey) (shortcutCacheEntry, bool) {
	shortcutCache.Lock()
	defer shortcutCache.Unlock()
	entry, ok := shortcutCache.entries[key]
	if !ok {
		return shortcutCacheEntry{}, false
	}
	if !time.Now().Before(entry.expires) {
		delete(shortcutCache.entries, key)
		shortcutCacheRemoveFromOrderLocked(key)
		return shortcutCacheEntry{}, false
	}
	return entry, true
}

func shortcutCachePut(key shortcutCacheKey, downloadID string, file *gdrive.File) uint64 {
	if file == nil || downloadID == "" {
		return 0
	}
	shortcutCache.Lock()
	defer shortcutCache.Unlock()
	// Dedupe + refresh FIFO position on every put (round 11):
	// a re-put is a fresh resolution, so it evicts last, and
	// order never carries the key twice.
	shortcutCacheRemoveFromOrderLocked(key)
	shortcutCache.order = append(shortcutCache.order, key)
	shortcutCache.nextGen++
	shortcutCache.entries[key] = shortcutCacheEntry{
		downloadID: downloadID, file: *file,
		expires: time.Now().Add(shortcutCacheTTL),
		gen:     shortcutCache.nextGen,
	}
	for len(shortcutCache.order) > 0 && len(shortcutCache.entries) > shortcutCacheMaxEntries {
		oldest := shortcutCache.order[0]
		shortcutCache.order = shortcutCache.order[1:]
		delete(shortcutCache.entries, oldest)
	}
	return shortcutCache.nextGen
}

// shortcutCacheDelete removes key unconditionally. Production
// eviction must use shortcutCacheEvict instead (round 14): a
// request acting on a stale hit must not delete a fresher entry
// re-resolved under the same key in the meantime.
func shortcutCacheDelete(key shortcutCacheKey) {
	shortcutCache.Lock()
	delete(shortcutCache.entries, key)
	shortcutCacheRemoveFromOrderLocked(key)
	shortcutCache.Unlock()
}

// shortcutCacheEvict removes key only if the stored entry is
// still the exact generation the caller read (round 14). A
// gen of 0 never matches (puts start at 1).
func shortcutCacheEvict(key shortcutCacheKey, gen uint64) {
	shortcutCache.Lock()
	if entry, ok := shortcutCache.entries[key]; ok && entry.gen == gen {
		delete(shortcutCache.entries, key)
		shortcutCacheRemoveFromOrderLocked(key)
	}
	shortcutCache.Unlock()
}

// genuineShortBody reports whether a short copy proves the
// upstream body itself ended early (round 14), as opposed to
// the client leaving: a disconnect / abandoned seek surfaces
// as a write error or a cancelled request context, and an
// idle stall as errIdleTimeout — none of those say the cached
// shortcut resolution is stale, so none may evict it. Only a
// clean EOF (chunked / no Content-Length) or an unexpected
// EOF against the promised length, with the client still
// present, is a genuine short body from upstream.
func genuineShortBody(copied, expectedLen int64, err error, clientGone bool) bool {
	if clientGone || expectedLen < 0 || copied >= expectedLen {
		return false
	}
	return err == nil || errors.Is(err, io.ErrUnexpectedEOF)
}

func clearShortcutCache() {
	shortcutCache.Lock()
	shortcutCache.entries = map[shortcutCacheKey]shortcutCacheEntry{}
	shortcutCache.order = nil
	shortcutCache.Unlock()
}

// parseRangeList parses a multi-range header ("bytes=0-1,3-4").
// valid=false for malformed syntax (or an absurd part count);
// satisfiable reports whether at least one part overlaps the
// file. Download ignores a valid multi-range and serves the
// full body (RFC 9110 permits ignoring Range) instead of the
// old 416 for a syntactically valid header; a multi-range with
// no satisfiable part is still 416.
func parseRangeList(header string, total int64) (satisfiable, valid bool) {
	if len(header) > 2048 {
		return false, false
	}
	rest, ok := strings.CutPrefix(strings.TrimSpace(header), "bytes=")
	if !ok {
		return false, false
	}
	parts := strings.Split(rest, ",")
	if len(parts) < 2 || len(parts) > 32 {
		return false, false
	}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		rawStart, rawEnd, cut := strings.Cut(part, "-")
		if !cut || !allDigits(rawStart) || !allDigits(rawEnd) ||
			(rawStart == "" && rawEnd == "") {
			return false, false
		}
		if _, present, invalid := parseRange("bytes="+part, total); present && !invalid {
			satisfiable = true
		} else if !present && !invalid {
			// Semantically invalid part (end before
			// start, zero suffix): the range-set is
			// invalid, ignore the whole header
			// (RFC 9110) instead of 416ing.
			return false, false
		}
	}
	return satisfiable, true
}

// googleAppsExport maps a Google Workspace native type to the
// files.export conversion Download serves for it (L11): Docs/Slides to
// PDF, Sheets to XLSX, Drawings to PNG. Native types have no direct
// media download (alt=media fails), so export is the only route.
func googleAppsExport(mimeType string) (exportMime, ext string, ok bool) {
	switch mimeType {
	case "application/vnd.google-apps.document",
		"application/vnd.google-apps.presentation":
		return "application/pdf", ".pdf", true
	case "application/vnd.google-apps.spreadsheet":
		return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", ".xlsx", true
	case "application/vnd.google-apps.drawing":
		return "image/png", ".png", true
	}
	return "", "", false
}

// isDownloadableMime reports whether Download can serve this type:
// ordinary files (media), shortcuts (resolved to their target), and
// exportable Workspace native types. Other native types (folder is
// handled separately; Forms/Sites/Maps/Jam/Script/...) cannot be
// downloaded or exported here.
func isDownloadableMime(mimeType string) bool {
	if mimeType == shortcutMimeType {
		return true
	}
	if strings.HasPrefix(mimeType, "application/vnd.google-apps.") {
		_, _, ok := googleAppsExport(mimeType)
		return ok
	}
	return true
}

// inlineAllowed reports whether a type may be served with an inline
// disposition (Security M7). Anything scriptable or sniffable —
// text/html, image/svg+xml, XML, JS, JSON, ... — is forced to
// attachment even when the panel asks for inline preview, so stored
// content can never execute in the panel's origin.
func inlineAllowed(mimeType string) bool {
	mt := strings.ToLower(strings.TrimSpace(strings.Split(mimeType, ";")[0]))
	switch {
	case mt == "image/svg+xml":
		return false
	case strings.HasPrefix(mt, "image/"),
		strings.HasPrefix(mt, "video/"),
		strings.HasPrefix(mt, "audio/"):
		return true
	case mt == "application/pdf", mt == "text/plain":
		return true
	}
	return false
}

// poolScanMayBeTransient reports whether a pool-wide lookup miss may be
// a transient failure rather than a definitive "not found" (L13). The
// drive package's definitive-vs-transient verdict (scanPool) is not
// exposed to handlers, so this is the best-effort mapping: an empty
// pool, or any account with recorded non-ok health (dead grant / quota
// probe error), means at least one account could not definitively
// answer, so the miss is unproven and handlers answer 503, not 404.
// A transient error that leaves no health mark (bare 5xx/network) can
// still slip through as 404 until drive exposes the verdict.
func poolScanMayBeTransient(pool *drive.Pool) bool {
	// A degraded / dirty pool snapshot may be missing the
	// account that holds the file (round 9 M8): a lookup miss
	// against it is unproven, so Download/Delete/Rename answer
	// 503 degraded instead of a definitive 404.
	if loadStatus := pool.LoadStatus(); loadStatus.Degraded || loadStatus.ReloadDirty {
		return true
	}
	emails := pool.Emails()
	if len(emails) == 0 {
		return true
	}
	for _, email := range emails {
		if status, _ := pool.AccountHealth(email); status != drive.HealthOK {
			return true
		}
	}
	return false
}

// Download mirrors GET /api/download/:file_id: locate
// the file in the pool, verify the archive subtree, then stream Google's
// media response to the client with 206/partial-content support.
//
// Improvement over the original Node version: pool scan runs in parallel and the lookup is
// TTL-cached, so repeatable range requests (video seeking) stop re-scanning
// every account on each request.
func Download(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Every download response, errors included (Security M7).
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.Header().Set("X-Content-Type-Options", "nosniff")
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
			// A failed reload can leave the pool empty while
			// accounts exist on disk: retry it (throttled,
			// dirty-aware) before declaring none connected.
			if !pool.ReloadDirty() || !pool.ReloadThrottled(r.Context()) || pool.Size() == 0 {
				writeErr(w, http.StatusServiceUnavailable, "No Google Drive account is connected.")
				return
			}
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
			// A miss while an account is unhealthy is unproven
			// (that account may hold the file but could not
			// answer): 503, not a definitive 404 (L13).
			if poolScanMayBeTransient(pool) {
				writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
				return
			}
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
		if verdict.Uncertain {
			// Ancestry walk timed out / Drive error: membership
			// is unproven, not disproven — 503, not 403.
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		}
		if !verdict.Allowed {
			writeErr(w, http.StatusForbidden, "File is outside the archive.")
			return
		}

		// Callers can long-poll ranges; cancel upstream when the client leaves.
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()

		// Resolve shortcuts to their target (L11). The shortcut sits
		// inside the archive (checked above), but its target might
		// not: every hop's target is re-verified FRESH against the
		// archive subtree, so a shortcut planted inside cannot be
		// used to read a file outside it. Hops are capped against
		// shortcut loops.
		downloadID := fileID
		file := found.File
		if file == nil {
			writeErr(w, http.StatusBadGateway, "Failed to download the file.")
			return
		}
		// One deadline for the whole shortcut resolution (all hops
		// + fresh ancestry checks), separate from the streaming
		// ctx so a slow chain cannot stack per-call timeouts.
		resolveCtx, resolveCancel := context.WithTimeout(ctx, 30*time.Second)
		defer resolveCancel()
		wasShortcut := file.MimeType == shortcutMimeType
		shortcutKey := shortcutCacheKey{pool: pool, stamp: found.Stamp,
			root: cfg.RootFolderID(), id: fileID}
		fromShortcutCache := false
		var shortcutGen uint64
		if wasShortcut {
			if hit, ok := shortcutCacheGet(shortcutKey); ok {
				shortcutGen = hit.gen
				// Cached resolution, fresh ancestry: the
				// target is re-verified against the archive
				// subtree on EVERY hit (round 10), and a
				// failed verdict evicts the entry.
				hitVerdict := pool.CheckWithinArchiveRootFresh(resolveCtx, found.Service, hit.downloadID, found.Stamp)
				switch {
				case hitVerdict.Trashed:
					shortcutCacheEvict(shortcutKey, shortcutGen)
					writeErr(w, http.StatusGone, "File is in the trash.")
					return
				case hitVerdict.Uncertain:
					// Evict on Uncertain too (round 11): the
					// cached target's ancestry is unproven —
					// it may have been moved out / trashed
					// in a way the walk could not confirm —
					// so the next request re-resolves from
					// the shortcut instead of re-trusting
					// this entry for its whole TTL. But an
					// Uncertain caused by the client leaving
					// mid-walk proves nothing (round 14):
					// keep the entry then.
					if r.Context().Err() == nil {
						shortcutCacheEvict(shortcutKey, shortcutGen)
					}
					writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
					return
				case !hitVerdict.Allowed:
					shortcutCacheEvict(shortcutKey, shortcutGen)
					writeErr(w, http.StatusForbidden, "File is outside the archive.")
					return
				}
				downloadID = hit.downloadID
				cachedFile := hit.file
				file = &cachedFile
				fromShortcutCache = true
			}
		}
		for hops := 0; file.MimeType == shortcutMimeType; hops++ {
			if hops >= 5 {
				writeErr(w, http.StatusBadGateway, "Failed to download the file.")
				return
			}
			targetID := ""
			if file.ShortcutDetails != nil {
				targetID = file.ShortcutDetails.TargetId
			}
			if targetID == "" {
				// FindFile does not fetch shortcutDetails; ask for it.
				metaCtx, metaCancel := context.WithTimeout(resolveCtx, driveCallTimeout)
				meta, err := found.Service.Files.Get(downloadID).
					Fields("shortcutDetails(targetId,targetMimeType)").
					SupportsAllDrives(true).
					Context(metaCtx).Do()
				metaCancel()
				if err != nil {
					pool.HandleAuthError(found.Stamp, err)
					log.Printf("Failed to resolve shortcut %s: %s", logRef(downloadID), logErrStatus(err))
					writeErr(w, http.StatusBadGateway, "Failed to download the file.")
					return
				}
				if meta.ShortcutDetails != nil {
					targetID = meta.ShortcutDetails.TargetId
				}
			}
			if !isValidDriveID(targetID) {
				writeErr(w, http.StatusBadGateway, "Failed to download the file.")
				return
			}
			if targetID == cfg.RootFolderID() {
				writeErr(w, http.StatusForbidden, "The archive root folder cannot be downloaded.")
				return
			}
			metaCtx, metaCancel := context.WithTimeout(resolveCtx, driveCallTimeout)
			target, err := found.Service.Files.Get(targetID).
				Fields("name, mimeType, size, parents, trashed, shortcutDetails(targetId,targetMimeType)").
				SupportsAllDrives(true).
				Context(metaCtx).Do()
			metaCancel()
			if err != nil {
				pool.HandleAuthError(found.Stamp, err)
				log.Printf("Failed to resolve shortcut target %s: %s", logRef(targetID), logErrStatus(err))
				var gerr *googleapi.Error
				if errors.As(err, &gerr) && gerr.Code == http.StatusNotFound && !poolScanMayBeTransient(pool) {
					writeErr(w, http.StatusNotFound, "File not found on any connected Google Drive account.")
				} else if errors.As(err, &gerr) && gerr.Code == http.StatusNotFound {
					// Degraded pool: the target may live on
					// the missing account (M8) — 503, not 404.
					writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
				} else {
					writeErr(w, http.StatusBadGateway, "Failed to download the file.")
				}
				return
			}
			if target.Trashed {
				writeErr(w, http.StatusGone, "File is in the trash.")
				return
			}
			if target.MimeType == drive.FolderMimeType {
				writeErr(w, http.StatusBadRequest, "Folders cannot be downloaded.")
				return
			}
			targetVerdict := pool.CheckWithinArchiveRootFresh(resolveCtx, found.Service, targetID, found.Stamp)
			if targetVerdict.Trashed {
				writeErr(w, http.StatusGone, "File is in the trash.")
				return
			}
			if targetVerdict.Uncertain {
				writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
				return
			}
			if !targetVerdict.Allowed {
				writeErr(w, http.StatusForbidden, "File is outside the archive.")
				return
			}
			downloadID = targetID
			file = target
		}
		if wasShortcut && !fromShortcutCache {
			// Keep the put generation (round 34 low): a
			// stale resolution discovered on THIS full
			// download (short body / status mismatch)
			// must evict the entry just stored, not only
			// entries read from cache.
			shortcutGen = shortcutCachePut(shortcutKey, downloadID, file)
		}

		filename := file.Name
		if filename == "" {
			filename = "download"
		}
		mimeType := file.MimeType
		if mimeType == "" {
			mimeType = "application/octet-stream"
		}
		totalSize := file.Size

		// Workspace native files have no media download: export them
		// (L11). The exported size is not the native size and export
		// does not support ranges, so a Range header is ignored and
		// the full conversion is served with 200.
		exportMime, exportExt, isExport := googleAppsExport(mimeType)
		if !isExport && strings.HasPrefix(mimeType, "application/vnd.google-apps.") {
			writeErr(w, http.StatusUnsupportedMediaType, "This Google Workspace file type cannot be downloaded.")
			return
		}
		if isExport {
			mimeType = exportMime
			totalSize = -1
			if !strings.HasSuffix(strings.ToLower(filename), exportExt) {
				filename += exportExt
			}
		}

		var rng byteRange
		var present bool
		// Round 34 low: totalSize==0 may mean size absent
		// from metadata, not an empty file -- satisfiability
		// cannot be judged, so ignore Range and serve the
		// full body (upstream length is trusted below)
		// instead of a false 416.
		if !isExport && totalSize > 0 && r.Header.Get("If-Range") == "" {
			// If-Range (round 33 low): this handler issues
			// no ETag/Last-Modified validator, so no
			// If-Range value can ever match the current
			// representation — RFC 9110 then requires
			// ignoring Range and serving the full body,
			// which is what skipping the parse does. (The
			// old code ignored If-Range and served the
			// range against a possibly-changed file.)
			var invalid bool
			rangeHeader := r.Header.Get("Range")
			if strings.Contains(rangeHeader, ",") {
				// Multi-range: serve the full body (Range may
				// be ignored) when at least one part is
				// satisfiable, instead of 416-ing a valid
				// header; no satisfiable part stays 416, and
				// a syntactically invalid header is ignored
				// with 200 (round 33 low).
				if satisfiable, valid := parseRangeList(rangeHeader, totalSize); valid && !satisfiable {
					invalid = true
				}
			} else {
				rng, present, invalid = parseRange(rangeHeader, totalSize)
			}
			if invalid {
				w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(totalSize, 10))
				writeErr(w, http.StatusRequestedRangeNotSatisfiable, "Invalid range.")
				return
			}
		}
		// Inline text preview without an explicit range: serve only the
		// first chunk the panel can render, as a proper 206. Any
		// Range header suppresses the cap: a single range is
		// honoured (seeking), and a valid multi-range is ignored
		// above, serving the full body with 200 (RFC 9110 allows
		// ignoring Range). Round 13 low: never substitute an
		// unrelated 0..cap-1 206 for a multi-range request — a
		// range client must get the ranges it asked for or the
		// full representation, not different bytes labelled as
		// its answer. The panel preview sends no Range, so the
		// cap still applies to it.
		inline := r.URL.Query().Get("inline") == "1"
		if inline && !present && r.Header.Get("Range") == "" &&
			totalSize > textPreviewCapBytes && isTextPreviewMime(mimeType) {
			rng = byteRange{start: 0, end: textPreviewCapBytes - 1}
			present = true
		}

		disposition := contentDisposition(filename)
		if inline && inlineAllowed(mimeType) {
			// Preview mode for allowlisted types only (Security
			// M7): scriptable types stay attachment even when
			// inline is requested.
			disposition = "inline" + disposition[len("attachment"):]
		}
		status := http.StatusOK
		acceptRanges := "bytes"
		if isExport {
			acceptRanges = "none"
		}
		headers := map[string]string{
			"Content-Disposition": disposition,
			"Accept-Ranges":       acceptRanges,
			"Content-Type":        mimeType,
			// Stored content must never execute in the panel
			// origin, inline or sniffed (Security M7).
			"Content-Security-Policy": "default-src 'none'; sandbox",
			"X-Content-Type-Options":  "nosniff",
		}
		var expectedLen int64 = -1
		download := func() (*http.Response, error) {
			if isExport {
				return found.Service.Files.Export(downloadID, exportMime).Context(ctx).Download()
			}
			call := found.Service.Files.Get(downloadID).SupportsAllDrives(true).Context(ctx)
			if present {
				call.Header().Set("Range", "bytes="+strconv.FormatInt(rng.start, 10)+"-"+strconv.FormatInt(rng.end, 10))
			}
			return call.Download()
		}
		if present {
			status = http.StatusPartialContent
			expectedLen = rng.end - rng.start + 1
			headers["Content-Range"] = "bytes " + strconv.FormatInt(rng.start, 10) + "-" + strconv.FormatInt(rng.end, 10) + "/" + strconv.FormatInt(totalSize, 10)
			headers["Content-Length"] = strconv.FormatInt(expectedLen, 10)
		} else if totalSize > 0 {
			expectedLen = totalSize
			headers["Content-Length"] = strconv.FormatInt(totalSize, 10)
		} else if totalSize == 0 {
			expectedLen = 0
			headers["Content-Length"] = "0"
		}

		if r.Method == http.MethodHead {
			// HEAD (round 9 M11): headers only, answered
			// from metadata — never fetch/stream the Drive
			// body just for the server to discard it. For
			// exports the converted size is unknowable
			// without fetching, so no Content-Length is
			// promised there. Round 35 low: a metadata
			// size of 0 may mean ABSENT, not empty -- do
			// not promise Content-Length: 0 for a file
			// whose GET would stream real bytes.
			if !present && totalSize == 0 {
				delete(headers, "Content-Length")
			}
			for k, v := range headers {
				w.Header().Set(k, v)
			}
			rc := http.NewResponseController(w)
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			w.WriteHeader(status)
			_ = rc.Flush()
			_ = rc.SetWriteDeadline(time.Time{})
			return
		}

		// Streaming concurrency cap (M11): shed load with
		// 503 + Retry-After when saturated instead of pinning
		// unbounded upstream streams.
		releaseSlot, slotOK := acquireDownloadSlot(ctx)
		if !slotOK {
			if r.Context().Err() == nil {
				w.Header().Set("Retry-After", retryAfterHeader(5))
				writeErr(w, http.StatusServiceUnavailable, "Too many downloads in progress. Try again shortly.")
			}
			return
		}
		defer releaseSlot()

		// Bound time-to-first-byte: the idle copy deadline only starts
		// once headers arrive, so a hung upstream initiation must not
		// pin the handler (client disconnect also cancels via ctx).
		// Mutex-guarded done flag (round 33 low): a bare
		// Stop() races the callback — the timer could fire
		// just as download() returned success and cancel
		// the body mid-stream. Serializing through mu
		// makes "init finished" and "cancel for stall"
		// mutually exclusive.
		var initMu sync.Mutex
		initDone := false
		initTimer := time.AfterFunc(downloadIdleTimeout, func() {
			initMu.Lock()
			defer initMu.Unlock()
			if !initDone {
				cancel()
			}
		})
		resp, err := download()
		initMu.Lock()
		initDone = true
		initMu.Unlock()
		initTimer.Stop()
		if err != nil {
			if shortcutGen != 0 && r.Context().Err() == nil {
				// Stale resolution: re-resolve next time.
				// A client disconnect during initiation
				// (round 14) proves nothing about the
				// cached entry, so keep it then; the
				// idle-init timeout still evicts (the
				// client is present, upstream hung).
				shortcutCacheEvict(shortcutKey, shortcutGen)
			}
			pool.HandleAuthError(found.Stamp, err)
			// Ticket holders are not necessarily the admin: never relay
			// Google's error text (or anything path-like) verbatim.
			log.Printf("Failed to download file %s: %s", logRef(fileID), logErrStatus(err))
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
			if shortcutGen != 0 {
				shortcutCacheEvict(shortcutKey, shortcutGen)
			}
			log.Printf("Download %s: upstream status %d, expected %d", logRef(fileID), resp.StatusCode, status)
			writeErr(w, http.StatusBadGateway, "Failed to download the file.")
			return
		}
		if !present && resp.ContentLength >= 0 {
			// Full download: trust the upstream length
			// over cached metadata (round 33 low). A
			// stale/absent metadata size previously
			// promised (and LimitReader-truncated to)
			// the wrong byte count, silently cutting
			// a grown file. Export size is likewise
			// only known from the upstream answer.
			expectedLen = resp.ContentLength
			headers["Content-Length"] = strconv.FormatInt(expectedLen, 10)
		} else if !present && resp.ContentLength < 0 && totalSize <= 0 {
			// Chunked upstream and no metadata size to
			// promise either: stream to EOF instead of
			// truncating at a fabricated 0. (With a
			// known metadata size the promise and the
			// short-body guard stay: Drive media
			// normally sends Content-Length, and a
			// chunked short body must still truncate-
			// error rather than read cleanly.)
			expectedLen = -1
			delete(headers, "Content-Length")
		}
		if present && expectedLen >= 0 && resp.ContentLength >= 0 && resp.ContentLength != expectedLen {
			if shortcutGen != 0 {
				shortcutCacheEvict(shortcutKey, shortcutGen)
			}
			log.Printf("Download %s: upstream Content-Length %d, expected %d", logRef(fileID), resp.ContentLength, expectedLen)
			writeErr(w, http.StatusBadGateway, "Failed to download the file.")
			return
		}
		if expectedLen >= 0 {
			// Stream exactly the promised bytes even if upstream sends more.
			resp.Body = io.NopCloser(io.LimitReader(resp.Body, expectedLen))
		}

		// Peek the first chunk BEFORE WriteHeader (round 33
		// low): an upstream that dies or stalls before its
		// first byte previously produced a 200/206 header
		// followed by a truncated body; now it is an
		// honest 502 while headers are still ours to
		// choose. The peek is idle-bounded by the same
		// mutex-guarded cancel pattern as initiation.
		peekBufPtr := downloadPeekBufPool.Get().(*[]byte)
		peekBuf := *peekBufPtr
		defer downloadPeekBufPool.Put(peekBufPtr)
		peekN, peekErr := peekDownloadBody(resp.Body, peekBuf, expectedLen,
			downloadIdleTimeout, cancel)
		// Short body proven at peek (round 34 low): EOF
		// with fewer bytes than promised is an honest 502
		// now, not a 200 header followed by truncation.
		if (peekErr != nil && peekErr != io.EOF) ||
			(peekErr == io.EOF && expectedLen > int64(peekN)) {
			if shortcutGen != 0 && r.Context().Err() == nil {
				shortcutCacheEvict(shortcutKey, shortcutGen)
			}
			pool.HandleAuthError(found.Stamp, peekErr)
			log.Printf("Download %s: upstream failed before first byte: %s", logRef(fileID), logErrStatus(peekErr))
			writeErr(w, http.StatusBadGateway, "Failed to download the file.")
			return
		}

		for k, v := range headers {
			w.Header().Set(k, v)
		}
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(downloadIdleTimeout))
		w.WriteHeader(status)

		var copied int64
		err = nil
		if peekN > 0 {
			var wn int
			wn, err = w.Write(peekBuf[:peekN])
			copied += int64(wn)
			if err == nil && wn != peekN {
				err = io.ErrShortWrite
			}
		}
		if err == nil && peekErr != io.EOF {
			var rest int64
			rest, err = copyIdleProgress(w, resp.Body, downloadIdleTimeout, func() {
				_ = rc.SetWriteDeadline(time.Now().Add(downloadIdleTimeout))
			})
			copied += rest
		}
		if shortcutGen != 0 && genuineShortBody(copied, expectedLen, err, r.Context().Err() != nil) {
			// Genuine short body through a cached shortcut
			// resolution (round 13 low): the cached
			// target/metadata no longer matches what Drive
			// serves, so evict — the next request
			// re-resolves instead of repeating the
			// truncated answer for the TTL. A short copy
			// from a client disconnect / abandoned seek /
			// idle stall is NOT this (round 14): the
			// resolution may be perfectly good, and
			// evicting on every seek-abandon would defeat
			// the cache for exactly the range-seek traffic
			// it exists for.
			shortcutCacheEvict(shortcutKey, shortcutGen)
		}
		if err == nil && expectedLen >= 0 && copied < expectedLen {
			// Upstream ended early despite promising expectedLen bytes
			// (headers already sent): treat as a mid-stream failure so
			// the connection is destroyed instead of the client hanging
			// on the missing tail or accepting a truncated file.
			err = errShortBody
			log.Printf("Download %s: short body %d of %d bytes", logRef(fileID), copied, expectedLen)
		}
		if err != nil {
			// Mid-stream error, idle stall, or client disconnect: destroy
			// the response the way res.destroy() did in the original Node
			// version, and cancel the upstream fetch.
			cancel()
			_ = upstreamBody.Close()
			log.Printf("Download %s interrupted: %s", logRef(fileID), logErrStatus(err))
			// Flush what was already written first, so the client sees
			// the headers/partial body and then a truncation error
			// rather than a bare connection reset.
			_ = rc.Flush()
			_ = rc.SetWriteDeadline(pastDeadline())
			return
		}
		// Flush the tail, THEN clear the write deadline so
		// keep-alive is not left with a near-expired deadline
		// from the last progress refresh.
		_ = rc.Flush()
		_ = rc.SetWriteDeadline(time.Time{})
	})
}

// peekDownloadBody reads the first chunk(s) of an
// upstream body before headers are committed (round 33
// low, idle semantics round 35 medium): the idle timer
// resets on every Read that returns bytes, so a slow
// drip that keeps progressing is not cancelled as
// stalled merely because the whole peek outlasted one
// idle window; a genuine stall (no bytes for the full
// idle timeout) cancels the upstream fetch via cancel,
// which unblocks the pending Read. Round 36 medium:
// the peek also has a TOTAL cap
// (downloadPeekTotalTimeout) so an endless drip cannot
// hold it indefinitely, and when the promised body is
// larger than the buffer the peek stops after the
// first bytes -- upstream is proven alive, the rest
// streams under the copy idle deadline, and a short
// body is then a mid-stream truncation, not something
// the peek could have proven anyway. Only a body that
// fits the buffer is peeked to EOF (short-body proof
// before headers).
func peekDownloadBody(body io.Reader, buf []byte, expectedLen int64, idle time.Duration, cancel context.CancelFunc) (int, error) {
	var lastProgress atomic.Int64
	lastProgress.Store(time.Now().UnixNano())
	// Capture before spawning: the timer goroutine must
	// not read the var racily against test restores.
	totalTimeout := downloadPeekTotalTimeout
	done := make(chan struct{})
	// Round 37 low: finishing the peek and cancelling
	// for stall/total are mutually exclusive under
	// finishMu. Previously the timer goroutine could
	// select the total/idle case just as the peek
	// returned successfully, and cancel the upstream
	// fetch AFTER the peek succeeded -- killing a
	// stream that had proven alive.
	var finishMu sync.Mutex
	finished := false
	cancelled := false
	cancelIfUnfinished := func() bool {
		finishMu.Lock()
		defer finishMu.Unlock()
		if finished {
			return false
		}
		cancelled = true
		cancel()
		return true
	}
	go func() {
		timer := time.NewTimer(idle)
		defer timer.Stop()
		total := time.NewTimer(totalTimeout)
		defer total.Stop()
		for {
			select {
			case <-done:
				return
			case <-total.C:
				cancelIfUnfinished()
				return
			case <-timer.C:
				quiet := time.Since(time.Unix(0, lastProgress.Load()))
				if quiet >= idle {
					cancelIfUnfinished()
					return
				}
				timer.Reset(idle - quiet)
			}
		}
	}()
	peekN := 0
	var peekErr error
	for peekErr == nil && peekN < len(buf) &&
		(peekN == 0 || (expectedLen > 0 &&
			int64(peekN) < expectedLen &&
			expectedLen <= int64(len(buf)))) {
		var n int
		n, peekErr = body.Read(buf[peekN:])
		if n > 0 {
			peekN += n
			lastProgress.Store(time.Now().UnixNano())
		}
	}
	finishMu.Lock()
	finished = true
	wasCancelled := cancelled
	finishMu.Unlock()
	close(done)
	// Round 38 low: the timer can win the race against
	// a Read that just returned success (cancel fires
	// after the bytes landed but before finished was
	// recorded). The upstream is then dead despite a
	// successful peek; report the failure here (honest
	// 502 before headers) instead of committing a 200
	// whose stream truncates immediately.
	// Round 39 low: a COMPLETE body (EOF reached, or the
	// promised length already buffered) is not rejected
	// by the timer race -- there is no remaining stream
	// for the cancel to truncate, and the caller judges
	// short-body from peekN/expectedLen itself.
	complete := peekErr == io.EOF ||
		(expectedLen > 0 && int64(peekN) >= expectedLen) ||
		(expectedLen == 0 && peekN == 0 && peekErr == nil)
	if wasCancelled && peekErr == nil && !complete {
		peekErr = context.Canceled
	}
	return peekN, peekErr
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
