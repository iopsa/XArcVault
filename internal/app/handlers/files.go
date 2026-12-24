package handlers

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"drivestash/internal/app/config"
	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
)

// fileItem mirrors the per-file JSON of the admin frontend. Pointers keep
// JavaScript's null/undefined semantics for absent Drive fields.
type fileItem struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	IsFolder     bool    `json:"is_folder"`
	MimeType     string  `json:"mime_type"`
	Size         *int64  `json:"size"`
	ModifiedTime *string `json:"modified_time"`
	DownloadURL  *string `json:"download_url"`
	Owner        *string `json:"owner"`
}

// filesListResponse mirrors the /api/files success envelope.
type filesListResponse struct {
	CurrentFolder string     `json:"current_folder"`
	IsRoot        bool       `json:"is_root"`
	Files         []fileItem `json:"files"`
	Truncated     bool       `json:"truncated,omitempty"`
	// TruncatedReason/Detail (round 11): why the listing is
	// partial — "limit" (page cap: folder really has more),
	// "error" (mid-pagination upstream failure), or "timeout"
	// (total budget exhausted). The panel note previously
	// always read "this folder has more, split it into
	// subfolders", which is wrong advice for error/timeout
	// (a retry may complete); the frontend can key its
	// wording off the reason/detail. Truncated stays for
	// compatibility.
	TruncatedReason string `json:"truncated_reason,omitempty"`
	TruncatedDetail string `json:"truncated_detail,omitempty"`
	// Degraded-pool surfacing (round 9 M8): present only when
	// the installed pool snapshot is degraded / a reload retry
	// is pending, so the panel can warn that accounts (and
	// their files) may be missing from this listing instead of
	// presenting it as complete.
	PoolReloadDegraded bool `json:"pool_reload_degraded,omitempty"`
	ReloadDirty        bool `json:"reload_dirty,omitempty"`
}

// rootUnconfiguredResponse mirrors the unconfigured/no-account early return.
type rootUnconfiguredResponse struct {
	CurrentFolder      string     `json:"current_folder"`
	IsRoot             bool       `json:"is_root"`
	Files              []fileItem `json:"files"`
	Message            string     `json:"message"`
	PoolReloadDegraded bool       `json:"pool_reload_degraded,omitempty"`
	ReloadDirty        bool       `json:"reload_dirty,omitempty"`
}

// ListFiles mirrors GET /api/files. Route attaches the
// read limiter + RequireAuth.
func ListFiles(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("folder_id")
		if target == "" {
			target = cfg.RootFolderID()
		}
		if target == rootPlaceholder || target == "" {
			loadStatus := pool.LoadStatus()
			writeFilesJSON(w, r, rootUnconfiguredResponse{
				CurrentFolder:      target,
				IsRoot:             true,
				Files:              []fileItem{},
				Message:            "The archive root is not configured yet. Add a Google Drive folder ID in oauth_config.json.",
				PoolReloadDegraded: loadStatus.Degraded,
				ReloadDirty:        loadStatus.ReloadDirty,
			})
			return
		}
		// Validate the shape before it reaches the Drive query (anti-injection).
		if !isValidDriveID(target) {
			writeErr(w, http.StatusBadRequest, "Invalid folder_id.")
			return
		}

		// One total budget for the pre-reload, ancestry check
		// and the whole pagination loop (M9): per-page 30s
		// timeouts alone let a 10-page listing pin the handler
		// for ~5 minutes of stacked Drive calls, and a budget
		// started only after the reload gave the reload a free
		// extra window on top. 90s covers a slow 10k-entry
		// folder while bounding the worst case; the per-page
		// timeout below still caps any single call. The write
		// deadline is derived from what remains (see
		// writeFilesJSONBudget).
		listCtx, listCancel := context.WithTimeout(r.Context(), listFilesBudget)
		defer listCancel()

		if pool.Size() == 0 && pool.ReloadDirty() {
			// A failed reload can leave the pool empty while
			// accounts exist on disk: retry it (throttled,
			// dirty-aware) before declaring none connected,
			// like Download/Upload. The boolean is not the
			// verdict: a degraded reload installs a usable
			// snapshot yet reports failure, so fall through
			// to PrimaryClientStamped either way. A dirty but
			// non-empty pool is NOT reloaded here — its
			// snapshot serves reads, and listing must not
			// trigger a Load on every request while one
			// unrelated account stays broken.
			pool.ReloadThrottled(listCtx)
		}
		client, stamp, err := pool.PrimaryClientStamped()
		if err != nil {
			// IsRoot follows the requested folder, as on the
			// success path (round 25): the pool can empty (or a
			// reload can land) while a subfolder is displayed,
			// and is_root:true there suppressed the frontend's
			// parent-directory row, stranding the user in the
			// subfolder with only the no-account message. The
			// placeholder branch above stays IsRoot:true — the
			// placeholder is not a real folder with a parent.
			loadStatus := pool.LoadStatus()
			writeFilesJSONBudget(w, r, rootUnconfiguredResponse{
				CurrentFolder:      target,
				IsRoot:             target == cfg.RootFolderID(),
				Files:              []fileItem{},
				Message:            "No Google Drive account is connected yet. Sign in to the admin panel and connect a storage account.",
				PoolReloadDegraded: loadStatus.Degraded,
				ReloadDirty:        loadStatus.ReloadDirty,
			}, listCtx)
			return
		}

		// The folder must be inside the archive subtree, not trashed, and
		// actually a folder.
		if status, detail, ok := checkDestFolder(listCtx, cfg, pool, client, target, stamp); !ok {
			if status == http.StatusForbidden {
				detail = "Folder is outside the archive."
			}
			writeErr(w, status, detail)
			return
		}

		query := "'" + escapeDriveQueryValue(target) + "' in parents and trashed = false"
		// Pagination: the original Node version returned only the first 1000 entries of a
		// folder. Continue nextPageToken up to 10 pages (10.000 file).
		const maxPages = 10
		// Pooled item slice + pointer arena: a fresh
		// make([]fileItem, 0, 1000) is ~88KB allocated (and
		// zeroed) per request even for a 3-file folder, and
		// each fileItem's pointer fields escaped individually
		// (up to 4 allocs/file). The arena backs those
		// pointers from two reused slices instead.
		bufs := listBuffersPool.Get().(*listBuffers)
		defer putListBuffers(bufs)
		items := bufs.items[:0]
		pageToken := ""
		truncatedReason := ""
		pagesFetched := 0
		// budgetExhausted reports total-budget expiry with the
		// client still present: after >=1 page that yields a
		// partial listing (truncated:true) instead of
		// discarding everything fetched (round 9 M9). A client
		// disconnect is not budget exhaustion — nobody is left
		// to read a partial response.
		budgetExhausted := func() bool {
			return pagesFetched > 0 && listCtx.Err() != nil && r.Context().Err() == nil
		}
		for page := 0; page < maxPages; page++ {
			if budgetExhausted() {
				truncatedReason = "timeout"
				break
			}
			call := client.Files.List().
				Q(query).
				PageSize(1000).
				Fields("nextPageToken, files(id, name, mimeType, size, modifiedTime, owners(emailAddress))").
				OrderBy("folder, name").
				SupportsAllDrives(true).
				IncludeItemsFromAllDrives(true)
			if pageToken != "" {
				call = call.PageToken(pageToken)
			}
			pageCtx, pageCancel := context.WithTimeout(listCtx, 30*time.Second)
			res, err := call.Context(pageCtx).Do()
			pageCancel()
			if err != nil {
				if budgetExhausted() {
					log.Printf("Listing folder %s: budget exhausted after %d page(s), returning %d entries truncated", logRef(target), pagesFetched, len(items))
					truncatedReason = "timeout"
					break
				}
				if pagesFetched > 0 && r.Context().Err() == nil {
					// Mid-pagination upstream error (round 10):
					// return what was fetched as a truncated
					// listing instead of discarding thousands
					// of entries and forcing a full refetch.
					pool.HandleAuthError(stamp, err)
					log.Printf("Listing folder %s: error after %d page(s), returning %d entries truncated: %s", logRef(target), pagesFetched, len(items), logErrStatus(err))
					truncatedReason = "error"
					break
				}
				bufs.items = items
				pool.HandleAuthError(stamp, err)
				log.Printf("Failed to list folder %s: %s", logRef(target), logErrStatus(err))
				writeErr(w, driveErrorStatus(err), "Failed to load files.")
				return
			}
			pagesFetched++
			for _, f := range res.Files {
				items = append(items, bufs.toFileItem(f))
			}
			if res.NextPageToken == "" {
				break
			}
			pageToken = res.NextPageToken
			if page == maxPages-1 {
				truncatedReason = "limit"
			}
		}
		bufs.items = items
		current := target
		loadStatus := pool.LoadStatus()
		writeFilesJSONBudget(w, r, filesListResponse{
			CurrentFolder:      current,
			IsRoot:             current == cfg.RootFolderID(),
			Files:              items,
			Truncated:          truncatedReason != "",
			TruncatedReason:    truncatedReason,
			TruncatedDetail:    truncatedDetail(truncatedReason),
			PoolReloadDegraded: loadStatus.Degraded,
			ReloadDirty:        loadStatus.ReloadDirty,
		}, listCtx)
	})
}

// listFilesBudget is the total upstream budget for one listing
// (ancestry check + all pages). A var so tests can shrink it.
var listFilesBudget = 90 * time.Second

// truncatedDetail is the client-safe wording for a partial
// listing, keyed by reason (round 11): only "limit" means the
// folder really has more entries; "error"/"timeout" are
// transient and a retry may complete the listing, so the
// wording must not tell the user to split the folder.
func truncatedDetail(reason string) string {
	switch reason {
	case "limit":
		return "This folder has more items than can be shown at once. Split it into subfolders to see the rest."
	case "error":
		return "Loading stopped partway due to a storage error. Refresh to try loading the rest."
	case "timeout":
		return "Loading timed out partway. Refresh to try loading the rest."
	}
	return ""
}

// listBuffers is the reusable scratch for one listing: the item
// slice plus the arena backing fileItem's pointer fields.
type listBuffers struct {
	items []fileItem
	sizes []int64
	strs  []string
	// Single-entry owner cache (performance pass): a listing's
	// rows overwhelmingly share one or two owners, and
	// normalizing the same address per row allocated per file.
	lastOwnerRaw  string
	lastOwnerNorm string
}

var listBuffersPool = sync.Pool{
	New: func() interface{} {
		return &listBuffers{items: make([]fileItem, 0, 1000)}
	},
}

// putListBuffers clears references (so pooled buffers never pin
// a previous listing's strings) and returns bufs to the pool,
// unless a huge folder grew it far past the common case —
// retaining a 10k-entry arena per P would cost more memory
// than the allocations it saves.
func putListBuffers(bufs *listBuffers) {
	if cap(bufs.items) > 2048 || cap(bufs.strs) > 8192 {
		return
	}
	clear(bufs.items)
	bufs.items = bufs.items[:0]
	clear(bufs.strs)
	bufs.strs = bufs.strs[:0]
	bufs.sizes = bufs.sizes[:0]
	bufs.lastOwnerRaw = ""
	bufs.lastOwnerNorm = ""
	listBuffersPool.Put(bufs)
}

func (b *listBuffers) ptrSize(v int64) *int64 {
	b.sizes = append(b.sizes, v)
	return &b.sizes[len(b.sizes)-1]
}

func (b *listBuffers) ptrString(s string) *string {
	b.strs = append(b.strs, s)
	return &b.strs[len(b.strs)-1]
}

// filesJSONGzipMinBytes is the smallest listing worth gzipping:
// below it the gzip framing/CPU costs more than the bytes saved.
const filesJSONGzipMinBytes = 1024

var filesGzipWriterPool = sync.Pool{
	New: func() interface{} {
		zw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return zw
	},
}

// filesBufPool recycles the JSON and gzip scratch buffers: a
// listing re-marshals on every folder navigation, and a fresh
// bytes.Buffer per request re-grows from zero each time.
// Buffers grown past filesBufPoolMaxCap (a 10k-entry listing)
// are dropped instead of retained.
const filesBufPoolMaxCap = 512 << 10

var filesBufPool = sync.Pool{
	New: func() interface{} { return new(bytes.Buffer) },
}

func getFilesBuf() *bytes.Buffer {
	buf := filesBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	return buf
}

func putFilesBuf(buf *bytes.Buffer) {
	if buf.Cap() > filesBufPoolMaxCap {
		return
	}
	buf.Reset()
	filesBufPool.Put(buf)
}

// appendJSONString appends s as a JSON string with the same
// escaping encoding/json's Encoder uses by default (HTML
// escaping of <, >, &, U+2028/U+2029, invalid UTF-8 replaced
// with U+FFFD), without reflection or allocation.
func appendJSONString(buf *bytes.Buffer, s string) {
	const hex = "0123456789abcdef"
	buf.WriteByte('"')
	start := 0
	for i := 0; i < len(s); {
		if b := s[i]; b < 0x80 {
			if b >= 0x20 && b != '"' && b != '\\' && b != '<' && b != '>' && b != '&' {
				i++
				continue
			}
			buf.WriteString(s[start:i])
			switch b {
			case '\\', '"':
				buf.WriteByte('\\')
				buf.WriteByte(b)
			case '\n':
				buf.WriteString(`\n`)
			case '\r':
				buf.WriteString(`\r`)
			case '\t':
				buf.WriteString(`\t`)
			default:
				buf.WriteString(`\u00`)
				buf.WriteByte(hex[b>>4])
				buf.WriteByte(hex[b&0xF])
			}
			i++
			start = i
			continue
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		if c == 0xFFFD && size == 1 {
			buf.WriteString(s[start:i])
			buf.WriteString(`\ufffd`)
			i++
			start = i
			continue
		}
		if c == '\u2028' || c == '\u2029' {
			buf.WriteString(s[start:i])
			buf.WriteString(`\u202`)
			buf.WriteByte(hex[c&0xF])
			i += size
			start = i
			continue
		}
		i += size
	}
	buf.WriteString(s[start:])
	buf.WriteByte('"')
}

func appendJSONBool(buf *bytes.Buffer, v bool) {
	if v {
		buf.WriteString("true")
	} else {
		buf.WriteString("false")
	}
}

func appendFileItemJSON(buf *bytes.Buffer, item fileItem) {
	buf.WriteString(`{"id":`)
	appendJSONString(buf, item.ID)
	buf.WriteString(`,"name":`)
	appendJSONString(buf, item.Name)
	buf.WriteString(`,"is_folder":`)
	appendJSONBool(buf, item.IsFolder)
	buf.WriteString(`,"mime_type":`)
	appendJSONString(buf, item.MimeType)
	buf.WriteString(`,"size":`)
	if item.Size == nil {
		buf.WriteString("null")
	} else {
		var num [20]byte
		buf.Write(strconv.AppendInt(num[:0], *item.Size, 10))
	}
	buf.WriteString(`,"modified_time":`)
	if item.ModifiedTime == nil {
		buf.WriteString("null")
	} else {
		appendJSONString(buf, *item.ModifiedTime)
	}
	buf.WriteString(`,"download_url":`)
	if item.DownloadURL == nil {
		buf.WriteString("null")
	} else {
		appendJSONString(buf, *item.DownloadURL)
	}
	buf.WriteString(`,"owner":`)
	if item.Owner == nil {
		buf.WriteString("null")
	} else {
		appendJSONString(buf, *item.Owner)
	}
	buf.WriteByte('}')
}

func appendFileItemsJSON(buf *bytes.Buffer, items []fileItem) {
	buf.WriteByte('[')
	for i, item := range items {
		if i > 0 {
			buf.WriteByte(',')
		}
		appendFileItemJSON(buf, item)
	}
	buf.WriteByte(']')
}

// encodeFilesPayload writes the two listing envelopes without
// reflection (performance pass: encoding/json over 1000-10000
// fileItems was a top listing cost). Field order and omitempty
// semantics match the struct tags exactly; anything else falls
// back to the Encoder. Returns false when payload is neither
// envelope (nothing written).
func encodeFilesPayload(buf *bytes.Buffer, payload interface{}) bool {
	switch resp := payload.(type) {
	case filesListResponse:
		buf.Grow(128 + len(resp.Files)*160)
		buf.WriteString(`{"current_folder":`)
		appendJSONString(buf, resp.CurrentFolder)
		buf.WriteString(`,"is_root":`)
		appendJSONBool(buf, resp.IsRoot)
		buf.WriteString(`,"files":`)
		if resp.Files == nil {
			buf.WriteString("null")
		} else {
			appendFileItemsJSON(buf, resp.Files)
		}
		if resp.Truncated {
			buf.WriteString(`,"truncated":true`)
		}
		if resp.TruncatedReason != "" {
			buf.WriteString(`,"truncated_reason":`)
			appendJSONString(buf, resp.TruncatedReason)
		}
		if resp.TruncatedDetail != "" {
			buf.WriteString(`,"truncated_detail":`)
			appendJSONString(buf, resp.TruncatedDetail)
		}
		if resp.PoolReloadDegraded {
			buf.WriteString(`,"pool_reload_degraded":true`)
		}
		if resp.ReloadDirty {
			buf.WriteString(`,"reload_dirty":true`)
		}
		buf.WriteString("}\n")
		return true
	case rootUnconfiguredResponse:
		buf.WriteString(`{"current_folder":`)
		appendJSONString(buf, resp.CurrentFolder)
		buf.WriteString(`,"is_root":`)
		appendJSONBool(buf, resp.IsRoot)
		buf.WriteString(`,"files":`)
		if resp.Files == nil {
			buf.WriteString("null")
		} else {
			appendFileItemsJSON(buf, resp.Files)
		}
		buf.WriteString(`,"message":`)
		appendJSONString(buf, resp.Message)
		if resp.PoolReloadDegraded {
			buf.WriteString(`,"pool_reload_degraded":true`)
		}
		if resp.ReloadDirty {
			buf.WriteString(`,"reload_dirty":true`)
		}
		buf.WriteString("}\n")
		return true
	}
	return false
}

// writeFilesJSON writes a ListFiles success envelope, gzip-encoded
// when the client accepts it and the payload is large enough (a
// 10k-entry listing is ~1-2MB of highly repetitive JSON; the panel
// re-lists on every folder navigation). Safe here: the body holds
// file metadata only — no secret shares the response with
// attacker-reflected input, so there is no compression-oracle
// surface — and the route is authenticated. Vary is set on both
// variants so a cache never serves one encoding to a client that
// asked for the other.
func writeFilesJSON(w http.ResponseWriter, r *http.Request, payload interface{}) {
	writeFilesJSONDeadline(w, r, payload, 60*time.Second)
}

// writeFilesJSONBudget is writeFilesJSON with the write deadline
// derived from the listing budget that remains (round 9 M9): the
// budget covers pre-reload + ancestry + pages + write sensibly —
// a listing that already spent most of its budget upstream does
// not get a fresh full 60s to dribble out, but a partial listing
// returned BECAUSE the budget expired still gets a bounded grace
// window to actually reach the client.
func writeFilesJSONBudget(w http.ResponseWriter, r *http.Request, payload interface{}, listCtx context.Context) {
	timeout := 60 * time.Second
	if deadline, ok := listCtx.Deadline(); ok {
		timeout = time.Until(deadline) + 15*time.Second
		if timeout < 15*time.Second {
			timeout = 15 * time.Second
		}
		if timeout > 60*time.Second {
			timeout = 60 * time.Second
		}
	}
	writeFilesJSONDeadline(w, r, payload, timeout)
}

func writeFilesJSONDeadline(w http.ResponseWriter, r *http.Request, payload interface{}, timeout time.Duration) {
	// Per-write deadline (M9): a 10k-entry listing is the
	// largest JSON body the panel serves, and a client that
	// stops reading must not pin the handler. 60s (vs
	// writeJSON's shorter timeout) for the bigger body on a
	// slow link.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeout))
	buf := getFilesBuf()
	defer putFilesBuf(buf)
	if !encodeFilesPayload(buf, payload) {
		// Encoder.Encode appends the newline Marshal+append
		// used to add, with the same HTML escaping.
		if err := json.NewEncoder(buf).Encode(payload); err != nil {
			writeJSON(w, http.StatusOK, payload)
			return
		}
	}
	data := buf.Bytes()
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Add("Vary", "Accept-Encoding")
	if len(data) >= filesJSONGzipMinBytes && acceptsGzip(r) {
		gz := getFilesBuf()
		defer putFilesBuf(gz)
		gz.Grow(len(data) / 4)
		zw := filesGzipWriterPool.Get().(*gzip.Writer)
		zw.Reset(gz)
		_, werr := zw.Write(data)
		cerr := zw.Close()
		filesGzipWriterPool.Put(zw)
		if werr == nil && cerr == nil && gz.Len() < len(data) {
			h.Set("Content-Encoding", "gzip")
			h.Set("Content-Length", strconv.Itoa(gz.Len()))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gz.Bytes())
			return
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// toFileItem mirrors the map in the original implementation.
func toFileItem(f *gdrive.File) fileItem {
	return (&listBuffers{}).toFileItem(f)
}

// toFileItem builds one listing row, backing the pointer fields
// from the arena slices instead of escaping a fresh variable per
// field per file. Arena growth may reallocate the backing array;
// pointers already handed out keep reading their (copied) value
// from the old array, which stays alive until the listing is
// marshaled and the buffers are cleared.
func (b *listBuffers) toFileItem(f *gdrive.File) fileItem {
	isFolder := f.MimeType == drive.FolderMimeType
	item := fileItem{
		ID:       f.Id,
		Name:     f.Name,
		IsFolder: isFolder,
		MimeType: f.MimeType,
	}
	// Size 0 is a real size for an ordinary empty file
	// (round 33 low: it previously rendered as null,
	// indistinguishable from "unknown"). Native Workspace
	// types and shortcuts report no size in listings, so
	// they keep null; a positive size always shows.
	if !isFolder && (f.Size > 0 ||
		(f.Size == 0 && f.MimeType != shortcutMimeType &&
			!strings.HasPrefix(f.MimeType, "application/vnd.google-apps."))) {
		item.Size = b.ptrSize(f.Size)
	}
	if f.ModifiedTime != "" {
		item.ModifiedTime = b.ptrString(f.ModifiedTime)
	}
	if !isFolder && f.Id != "" && isDownloadableMime(f.MimeType) {
		// Google Workspace native types that files.export cannot
		// convert (Forms, Sites, Maps, ...) get no download_url:
		// offering one would only lead to a failed media download
		// (L11). Exportable native types and shortcuts keep theirs;
		// Download resolves/exports them.
		item.DownloadURL = b.ptrString("/api/download/" + f.Id)
	}
	// First KNOWN owner, not blindly Owners[0] (round 33
	// low): Drive sometimes leads with an entry whose
	// email is omitted (shared-drive items).
	ownerRaw := ""
	for _, o := range f.Owners {
		if o != nil && o.EmailAddress != "" {
			ownerRaw = o.EmailAddress
			break
		}
	}
	if ownerRaw != "" {
		// Canonical (lowercased) so the panel can match the owner
		// against pooled account emails regardless of the casing
		// Drive reports. Cached per listing (see listBuffers);
		// normalizeEmailFast avoids the allocation entirely for
		// an already-canonical address.
		raw := ownerRaw
		if raw != b.lastOwnerRaw {
			b.lastOwnerRaw = raw
			b.lastOwnerNorm = normalizeEmailFast(raw)
		}
		item.Owner = b.ptrString(b.lastOwnerNorm)
	}
	return item
}
