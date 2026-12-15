package handlers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/googleapi"
)

const (
	// uploadIdleTimeout bounds a stall while receiving the multipart body;
	// steady progress resets it (idle-progress deadline, not a total cap).
	uploadIdleTimeout = 2 * time.Minute
	// uploadDriveIdleTimeout bounds a stall in the server->Drive leg (no
	// chunk read from the staging file for this long cancels the upload).
	uploadDriveIdleTimeout = 5 * time.Minute
	// reserveChunkBytes is the quota-reservation increment for uploads
	// without a declared Content-Length (chunked transfer encoding).
	reserveChunkBytes = 8 << 20
	// Multipart shape caps: one file plus a handful of small fields.
	maxMultipartParts  = 20
	maxMultipartFields = 10
	maxFieldBytes      = 4096
	// Bounded drains for rejected/extra parts and the post-response tail.
	drainPartCapBytes = 16 << 20
	drainRestCapBytes = 32 << 20
	drainRestMaxParts = 16
	drainRestTimeout  = 30 * time.Second
	// multipartOverheadAllowance covers boundaries/headers/fields when
	// comparing a declared Content-Length against the file-size limit.
	multipartOverheadAllowance = 64 << 10
	// diskSafetyMargin keeps staging from filling the disk to the last byte.
	diskSafetyMargin = 1 << 20
)

// uploadTarget is the account currently claimed for this upload. It can
// switch mid-staging when growing the reservation on the current account
// fails and another account can claim the staged bytes instead.
type uploadTarget struct {
	email       string
	free        int64
	reservation *drive.UploadReservation
}

// Upload mirrors POST /api/upload: receive one multipart
// file, verify the target folder, buffer it into a 0600 temp file, then send
// a resumable upload to the pooled account with the most free (capped) bytes.
//
// Quota/disk accounting (chunked uploads included):
//   - a declared Content-Length is reserved in full up front, retrying the
//     next account when the reservation fails;
//   - without one (chunked), the reservation grows incrementally as staging
//     grows, switching accounts if a grow fails and another account fits;
//   - local staging disk space is checked before and during staging, always;
//   - reservations are strict (no silent success on a stale quota cache)
//     and idle-expire, so abandoned uploads cannot pin quota.
//
// The Drive upload starts only after the whole multipart body is read, so a
// folder_id sent after the file part (or a second file part) is rejected
// clearly instead of being silently ignored.
func Upload(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var stateMu sync.Mutex
		responded := false
		tmpPath := ""
		var target *uploadTarget

		removeTmp := func() {
			stateMu.Lock()
			p := tmpPath
			tmpPath = ""
			stateMu.Unlock()
			if p != "" {
				_ = os.Remove(p)
			}
		}
		rc := http.NewResponseController(w)
		fail := func(status int, detail string) {
			stateMu.Lock()
			done := responded
			responded = true
			stateMu.Unlock()
			if done {
				return
			}
			removeTmp()
			_ = rc.SetReadDeadline(time.Time{})
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			writeErr(w, status, detail)
		}
		succeed := func(payload interface{}) {
			stateMu.Lock()
			done := responded
			responded = true
			stateMu.Unlock()
			if done {
				return
			}
			_ = rc.SetReadDeadline(time.Time{})
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			writeJSON(w, http.StatusOK, payload)
		}
		respondedNow := func() bool {
			stateMu.Lock()
			defer stateMu.Unlock()
			return responded
		}
		resetReadIdle := func() {
			_ = rc.SetReadDeadline(time.Now().Add(uploadIdleTimeout))
		}

		// Client disconnect => drop the temp file (mirrors req.on('aborted')).
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		go func() {
			select {
			case <-r.Context().Done():
				removeTmp()
				cancel()
			case <-ctx.Done():
			}
		}()
		defer func() {
			if target != nil {
				target.reservation.Release()
			}
		}()

		declaredBytes := r.ContentLength // -1 when chunked/unknown
		perFileLimit := cfg.MaxUploadBytes()

		// Disk check always, before receiving the body.
		if err := os.MkdirAll(cfg.UploadTmpDir(), 0o700); err != nil {
			log.Printf("[Upload] staging dir unavailable: %v", err)
			fail(http.StatusInternalServerError, "Upload staging is unavailable.")
			return
		}
		avail, derr := diskFreeBytes(cfg.UploadTmpDir())
		if derr != nil {
			log.Printf("[Upload] disk check failed: %v", derr)
			fail(http.StatusInternalServerError, "Upload staging is unavailable.")
			return
		}
		if declaredBytes > 0 && declaredBytes > avail {
			fail(http.StatusInsufficientStorage, "Not enough local disk space to stage this upload.")
			return
		}
		if perFileLimit > 0 && declaredBytes > perFileLimit+multipartOverheadAllowance {
			fail(http.StatusRequestEntityTooLarge,
				fmt.Sprintf("File exceeds the %s limit.", formatBytes(perFileLimit)))
			return
		}

		// Pick an account and claim the initial reservation, retrying the
		// next account when reserving on the best one fails.
		tried := map[string]bool{}
		pickTarget := func(needFor func(free int64) int64) bool {
			for len(tried) < pool.Size() {
				email, free, err := pool.BestUploadAccountExcluding(ctx, tried)
				if err != nil {
					return false
				}
				tried[email] = true
				need := needFor(free)
				if need > free {
					continue
				}
				res := pool.NewUploadReservation(email)
				if res.Grow(ctx, need) {
					if target != nil {
						target.reservation.Release()
					}
					target = &uploadTarget{email: email, free: free, reservation: res}
					return true
				}
				res.Release()
			}
			return false
		}

		initialNeed := func(free int64) int64 {
			if declaredBytes > 0 {
				return declaredBytes
			}
			if free < reserveChunkBytes {
				return free
			}
			return reserveChunkBytes
		}
		if !pickTarget(initialNeed) {
			fail(http.StatusRequestEntityTooLarge,
				"Not enough storage left, or it is fully reserved by uploads already in progress. Try again shortly.")
			return
		}
		// Effective byte limit for the staged file; recomputed on switch.
		limitFor := func(free int64) int64 {
			limit := free
			if perFileLimit > 0 && perFileLimit < limit {
				limit = perFileLimit
			}
			return limit
		}
		if declaredBytes > limitFor(target.free)+multipartOverheadAllowance {
			fail(http.StatusRequestEntityTooLarge, fmt.Sprintf(
				"Not enough storage left. The per-account cap of %s is reached; %s remains.",
				formatBytes(cfg.AccountStorageCapBytes()), formatBytes(target.free)))
			return
		}

		// ensure grows the reservation (and re-checks disk) ahead of the
		// staged bytes. Called by the staging sink before each write.
		var lastDiskTarget int64
		ensure := func(targetBytes int64) error {
			if targetBytes > limitFor(target.free) {
				return errExceeded
			}
			// Disk: always re-checked as staging grows.
			if targetBytes > lastDiskTarget {
				availNow, err := diskFreeBytes(cfg.UploadTmpDir())
				if err != nil {
					log.Printf("[Upload] disk check failed: %v", err)
					return errDiskFull
				}
				if availNow < (targetBytes-lastDiskTarget)+diskSafetyMargin {
					return errDiskFull
				}
				lastDiskTarget = targetBytes
			}
			rounded := targetBytes
			if declaredBytes <= 0 {
				rounded = ((targetBytes + reserveChunkBytes - 1) / reserveChunkBytes) * reserveChunkBytes
			}
			if rounded > target.reservation.Bytes() {
				delta := rounded - target.reservation.Bytes()
				if !target.reservation.Grow(ctx, delta) {
					// Retry the next account: it must claim everything
					// staged so far (rounded) in one reservation.
					if !pickTarget(func(free int64) int64 { return rounded }) {
						return errReserveFailed
					}
					if targetBytes > limitFor(target.free) {
						return errExceeded
					}
				}
			}
			target.reservation.Touch()
			return nil
		}

		mr, err := r.MultipartReader()
		if err != nil {
			fail(http.StatusBadRequest, "Failed to read upload.")
			return
		}

		folderID := cfg.RootFolderID()
		folderIDSeen := false
		fileSeen := false
		partsSeen := 0
		fieldsSeen := 0
		var filename, mimeType, uploadFolder string
		var stagedSize int64

		for {
			resetReadIdle()
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				if !respondedNow() {
					log.Printf("[Upload] multipart read failed: %v", err)
					fail(http.StatusBadRequest, "Failed to read upload.")
				}
				return
			}
			partsSeen++
			if partsSeen > maxMultipartParts {
				part.Close()
				fail(http.StatusBadRequest, "Failed to read upload: too many parts.")
				drainRest(mr)
				return
			}
			if part.FileName() == "" {
				fieldsSeen++
				if fieldsSeen > maxMultipartFields {
					part.Close()
					fail(http.StatusBadRequest, "Failed to read upload: too many form fields.")
					drainRest(mr)
					return
				}
				resetReadIdle()
				val, ferr := io.ReadAll(io.LimitReader(part, maxFieldBytes+1))
				part.Close()
				if ferr != nil {
					log.Printf("[Upload] field read failed: %v", ferr)
					fail(http.StatusBadRequest, "Failed to read upload.")
					drainRest(mr)
					return
				}
				if len(val) > maxFieldBytes {
					fail(http.StatusBadRequest, "Failed to read upload: field too large.")
					drainRest(mr)
					return
				}
				if part.FormName() == "folder_id" {
					if fileSeen {
						fail(http.StatusBadRequest, "folder_id must be sent before the file part.")
						drainRest(mr)
						return
					}
					if folderIDSeen {
						fail(http.StatusBadRequest, "folder_id was sent more than once.")
						drainRest(mr)
						return
					}
					folderIDSeen = true
					if v := strings.TrimSpace(string(val)); v != "" {
						folderID = v
					}
				}
				continue
			}

			if fileSeen {
				drainBounded(part, drainPartCapBytes)
				part.Close()
				fail(http.StatusBadRequest, "Only one file per upload is allowed.")
				drainRest(mr)
				return
			}
			fileSeen = true
			uploadFolder = folderID
			filename = sanitizeName(baseName(part.FileName()))
			if filename == "" {
				filename = "upload"
			}
			mimeType = part.Header.Get("Content-Type")
			if mimeType == "" {
				mimeType = "application/octet-stream"
			}

			reject := func(status int, detail string) {
				drainBounded(part, drainPartCapBytes)
				part.Close()
				fail(status, detail)
				drainRest(mr)
			}

			if uploadFolder == rootPlaceholder || uploadFolder == "" {
				reject(http.StatusBadRequest, "ROOT_FOLDER_ID is not configured yet.")
				return
			}
			if !isValidDriveID(uploadFolder) {
				reject(http.StatusBadRequest, "Invalid folder_id.")
				return
			}
			if respondedNow() {
				part.Close()
				return
			}
			svc := pool.ClientByEmail(target.email)
			if svc == nil {
				reject(http.StatusInternalServerError, "Upload preparation failed: the upload account is no longer available.")
				return
			}
			if status, detail, ok := checkDestFolder(ctx, cfg, pool, svc, uploadFolder, target.email); !ok {
				reject(status, detail)
				return
			}
			if respondedNow() {
				part.Close()
				return
			}

			tmp, terr := os.CreateTemp(cfg.UploadTmpDir(), "upload_*")
			if terr != nil {
				log.Printf("[Upload] temp file failed: %v", terr)
				reject(http.StatusInternalServerError, "Failed to stage the upload.")
				return
			}
			stateMu.Lock()
			tmpPath = tmp.Name()
			stateMu.Unlock()

			log.Printf("[Upload] Receiving '%s', staging to disk...", filename)
			resetReadIdle()
			written, cerr := copyStaging(tmp, part, perFileLimit, ensure, resetReadIdle)
			part.Close()
			if cerr != nil {
				tmp.Close()
				removeTmp()
				switch {
				case errors.Is(cerr, errExceeded):
					limitMsg := fmt.Sprintf("File exceeds the %s limit.", formatBytes(perFileLimit))
					if perFileLimit <= 0 || target.free < perFileLimit {
						limitMsg = fmt.Sprintf(
							"Not enough storage left. The per-account cap of %s is reached; %s remains.",
							formatBytes(cfg.AccountStorageCapBytes()), formatBytes(target.free))
					}
					fail(http.StatusRequestEntityTooLarge, limitMsg)
				case errors.Is(cerr, errReserveFailed):
					fail(http.StatusRequestEntityTooLarge,
						"Storage is fully reserved by uploads already in progress. Try again shortly.")
				case errors.Is(cerr, errDiskFull):
					fail(http.StatusInsufficientStorage,
						"Not enough local disk space to stage this upload.")
				default:
					log.Printf("[Upload] receive failed: %v", cerr)
					fail(http.StatusBadRequest, "Failed to receive the file.")
				}
				drainRest(mr)
				return
			}
			stagedSize = written
			if err := tmp.Close(); err != nil {
				removeTmp()
				log.Printf("[Upload] temp close failed: %v", err)
				fail(http.StatusInternalServerError, "Failed to stage the upload.")
				drainRest(mr)
				return
			}
			// Keep reading: trailing parts are validated before the Drive
			// upload starts (folder_id after the file, extra files, caps).
		}

		if !fileSeen {
			if !respondedNow() {
				fail(http.StatusBadRequest, "No file was uploaded.")
			}
			return
		}
		if respondedNow() {
			removeTmp()
			return
		}
		_ = rc.SetReadDeadline(time.Time{})

		stateMu.Lock()
		stagedPath := tmpPath
		stateMu.Unlock()

		svc := pool.ClientByEmail(target.email)
		if svc == nil {
			removeTmp()
			fail(http.StatusInternalServerError, "Upload preparation failed: the upload account is no longer available.")
			return
		}
		// The account may have switched during staging; re-verify the
		// destination through the account that will actually upload.
		if status, detail, ok := checkDestFolder(ctx, cfg, pool, svc, uploadFolder, target.email); !ok {
			removeTmp()
			fail(status, detail)
			return
		}

		log.Printf("[Upload] Sending '%s' to Google Drive (%s)", filename, target.email)
		src, oerr := os.Open(stagedPath)
		if oerr != nil {
			removeTmp()
			log.Printf("[Upload] staged file open failed: %v", oerr)
			fail(http.StatusInternalServerError, "Failed to stage the upload.")
			return
		}

		// Idle-progress watchdog for the Drive leg + reservation heartbeat.
		uploadCtx, uploadCancel := context.WithCancel(ctx)
		var lastProgress atomic.Int64
		lastProgress.Store(time.Now().UnixNano())
		progress := func() {
			lastProgress.Store(time.Now().UnixNano())
			target.reservation.Touch()
		}
		watchdogDone := make(chan struct{})
		go func() {
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-watchdogDone:
					return
				case <-ticker.C:
					idle := time.Since(time.Unix(0, lastProgress.Load()))
					if idle > uploadDriveIdleTimeout {
						log.Printf("[Upload] Drive leg stalled for %s, cancelling", idle)
						uploadCancel()
						return
					}
				}
			}
		}()
		uploaded, uerr := resumeUpload(uploadCtx, svc, gdrive.File{
			Name:    filename,
			Parents: []string{uploadFolder},
		}, &touchReaderAt{f: src, touch: progress}, stagedSize, mimeType, "id, name, size, webContentLink")
		close(watchdogDone)
		uploadCancel()
		src.Close()
		if uerr != nil {
			if isQuotaExceeded(uerr) {
				pool.InvalidateQuota(target.email)
			}
			pool.HandleAuthError(target.email, uerr)
			removeTmp()
			// Never relay Google's error verbatim (paths/quota internals).
			log.Printf("[Upload] Google Drive upload failed: %v", uerr)
			fail(http.StatusBadGateway, "Failed to upload the file to Google Drive.")
			return
		}

		pool.MarkInArchive(uploaded.Id)
		auditLog(cfg, "upload", filename+" -> "+target.email)
		removeTmp()
		log.Printf("[Upload] Finished '%s' (%d bytes) to %s", filename, stagedSize, target.email)
		succeed(uploadResponse{
			Status:      "success",
			AccountUsed: target.email,
			FileInfo: uploadFileInfo{
				ID:             uploaded.Id,
				Name:           uploaded.Name,
				Size:           uploaded.Size,
				WebContentLink: uploaded.WebContentLink,
			},
		})
	})
}

type uploadFileInfo struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Size           int64  `json:"size"`
	WebContentLink string `json:"webContentLink"`
}

type uploadResponse struct {
	Status      string         `json:"status"`
	AccountUsed string         `json:"account_used"`
	FileInfo    uploadFileInfo `json:"file_info"`
}

// touchReaderAt reports read progress (reservation heartbeat + Drive-leg
// idle watchdog) while the resumable uploader pulls chunks.
type touchReaderAt struct {
	f     *os.File
	touch func()
}

func (t *touchReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := t.f.ReadAt(p, off)
	if n > 0 && t.touch != nil {
		t.touch()
	}
	return n, err
}

// resumeUpload performs a resumable (chunked) upload with known size
// (mirrors uploadType: 'resumable' in the original implementation). The Go client
// requires an io.ReaderAt — os.File satisfies it natively.
func resumeUpload(ctx context.Context, svc *gdrive.Service, meta gdrive.File, src io.ReaderAt, size int64, mimeType, fields string) (*gdrive.File, error) {
	call := svc.Files.Create(&meta).Fields(googleapi.Field(fields)).Context(ctx)
	call = call.ResumableMedia(ctx, src, size, mimeType)
	file, err := call.Do()
	if err != nil {
		return nil, err
	}
	return file, nil
}

// isQuotaExceeded detects Drive's storageQuotaExceeded (403).
func isQuotaExceeded(err error) bool {
	var gerr *googleapi.Error
	if errors.As(err, &gerr) {
		if gerr.Code == http.StatusForbidden {
			for _, e := range gerr.Errors {
				if e.Reason == "storageQuotaExceeded" {
					return true
				}
			}
		}
		return strings.Contains(gerr.Message, "storageQuotaExceeded")
	}
	return strings.Contains(err.Error(), "storageQuotaExceeded")
}

// baseName mirrors path.basename(): strips both / and \ components.
func baseName(name string) string {
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	if name == "" {
		name = "upload"
	}
	return name
}

// drainRest consumes the remaining multipart parts in the background so the
// response already written reaches the client while it finishes its body
// (parity with busboy continuing after fail()). It is strictly bounded —
// total bytes, part count and wall time — after which the connection is
// simply closed by the server.
func drainRest(mr *multipart.Reader) {
	go func() {
		deadline := time.Now().Add(drainRestTimeout)
		var drained int64
		for parts := 0; parts < drainRestMaxParts && drained < drainRestCapBytes && time.Now().Before(deadline); parts++ {
			part, err := mr.NextPart()
			if err != nil {
				return
			}
			drained += drainBounded(part, drainRestCapBytes-drained)
			part.Close()
		}
	}()
}
