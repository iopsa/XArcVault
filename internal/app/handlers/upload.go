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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/googleapi"
)

// Upload mirrors POST /api/upload: receive one multipart
// file, verify the target folder, buffer it into a 0600 temp file, then send
// a resumable upload to the pooled account with the most free (capped) bytes.
//
// Improvements over the original Node version:
//   - quota probes are parallel and 60s-cached (was a serial per-upload storm)
//   - a storageQuotaExceeded failure invalidates the cache and retries once
//   - folder_id is snapshot per file part identically, so later fields cannot
//     repoint the destination
func Upload(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var stateMu sync.Mutex
		responded := false
		tmpPath := ""

		removeTmp := func() {
			stateMu.Lock()
			p := tmpPath
			tmpPath = ""
			stateMu.Unlock()
			if p != "" {
				_ = os.Remove(p)
			}
		}
		fail := func(status int, detail string) {
			stateMu.Lock()
			done := responded
			responded = true
			stateMu.Unlock()
			if done {
				return
			}
			removeTmp()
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
			writeJSON(w, http.StatusOK, payload)
		}
		respondedNow := func() bool {
			stateMu.Lock()
			defer stateMu.Unlock()
			return responded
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

		bestEmail, freeBytes, err := pool.BestUploadAccount(ctx)
		if err != nil {
			fail(http.StatusInternalServerError, "Upload preparation failed: "+err.Error())
			return
		}

		perFileLimit := cfg.MaxUploadBytes() // 0 = unlimited (parity: the original Node version treats 0 as "unlimited")
		uploadByteLimit := freeBytes
		if perFileLimit > 0 && perFileLimit < uploadByteLimit {
			uploadByteLimit = perFileLimit
		}

		// Reserve this upload's bytes against the account quota and check
		// local staging space before receiving the body, so parallel uploads
		// and a full disk fail early instead of after a long transfer.
		var declaredBytes int64
		if declared := r.Header.Get("Content-Length"); declared != "" {
			if n, perr := strconv.ParseInt(declared, 10, 64); perr == nil {
				declaredBytes = n
			}
		}
		if declaredBytes > 0 {
			if avail, derr := diskFreeBytes(cfg.UploadTmpDir()); derr == nil && declaredBytes > avail {
				fail(http.StatusInsufficientStorage,
					"Not enough local disk space to stage this upload.")
				return
			}
			if !pool.ReserveUpload(bestEmail, declaredBytes) {
				fail(http.StatusRequestEntityTooLarge,
					"Storage is fully reserved by uploads already in progress. Try again shortly.")
				return
			}
			defer pool.ReleaseUpload(bestEmail, declaredBytes)
		}

		// Early 413 via Content-Length.
		if declared := r.Header.Get("Content-Length"); declared != "" {
			if n, perr := strconv.ParseInt(declared, 10, 64); perr == nil && n > freeBytes {
				detail := fmt.Sprintf(
					"Not enough storage left. The per-account cap of %s is reached; %s remains.",
					formatBytes(cfg.AccountStorageCapBytes()), formatBytes(freeBytes))
				fail(http.StatusRequestEntityTooLarge, detail)
				return
			}
		}

		mr, err := r.MultipartReader()
		if err != nil {
			fail(http.StatusBadRequest, "Failed to read upload: "+err.Error())
			return
		}

		folderID := cfg.RootFolderID()
		fileSeen := false
		fieldsSeen := 0

		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				if !respondedNow() {
					fail(http.StatusBadRequest, "Failed to read upload: "+err.Error())
				}
				return
			}
			if part.FileName() == "" {
				fieldsSeen++
				if fieldsSeen > 10 {
					part.Close()
					fail(http.StatusBadRequest, "Failed to read upload: too many form fields.")
					drainRest(mr)
					return
				}
				val, ferr := io.ReadAll(io.LimitReader(part, 4096+1))
				part.Close()
				if ferr != nil {
					fail(http.StatusBadRequest, "Failed to read upload: "+ferr.Error())
					drainRest(mr)
					return
				}
				if len(val) > 4096 {
					fail(http.StatusBadRequest, "Failed to read upload: field too large.")
					drainRest(mr)
					return
				}
				if name := part.FormName(); name == "folder_id" {
					if v := string(val); v != "" {
						folderID = v
					}
				}
				continue
			}

			if fileSeen {
				// Only one file per request; extra parts are drained (parity
				// with limits.files=1 in busboy purposes).
				_, _ = io.Copy(io.Discard, io.LimitReader(part, 64<<20))
				part.Close()
				continue
			}
			fileSeen = true

			uploadFolder := folderID // snapshot: later fields cannot repoint it
			filename := baseName(part.FileName())
			mimeType := part.Header.Get("Content-Type")
			if mimeType == "" {
				mimeType = "application/octet-stream"
			}

			reject := func(status int, detail string) {
				_, _ = io.Copy(io.Discard, io.LimitReader(part, 64<<20))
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

			svc := pool.ClientByEmail(bestEmail)
			if svc == nil {
				reject(http.StatusInternalServerError, "Upload preparation failed: the upload account is no longer available.")
				return
			}
			if !pool.IsWithinArchiveRoot(ctx, svc, uploadFolder, bestEmail) {
				// Part paused by backpressure while the check runs — the same
				// effect as fileStream.pause() in the original implementation.
				reject(http.StatusForbidden, "Destination folder is outside the archive.")
				return
			}
			if respondedNow() {
				part.Close()
				return
			}

			tmp, terr := os.CreateTemp(cfg.UploadTmpDir(), "upload_*")
			if terr != nil {
				reject(http.StatusInternalServerError, "Failed to write the temporary file: "+terr.Error())
				return
			}
			stateMu.Lock()
			tmpPath = tmp.Name()
			stateMu.Unlock()

			log.Printf("[Upload] Receiving '%s', staging to disk...", filename)

			written, cerr := listenCopy(tmp, part, uploadByteLimit)
			if cerr != nil && !errors.Is(cerr, errExceeded) {
				tmp.Close()
				removeTmp()
				// A read failure while copying means the client dropped off.
				reject(http.StatusBadRequest, "Failed to receive the file: "+cerr.Error())
				return
			}
			if errors.Is(cerr, errExceeded) {
				tmp.Close()
				removeTmp()
				limitMsg := fmt.Sprintf("File exceeds the %s limit.", formatBytes(cfg.MaxUploadBytes()))
				if uploadByteLimit == freeBytes && freeBytes < perFileLimit {
					limitMsg = fmt.Sprintf(
						"Not enough storage left. The per-account cap of %s is reached; %s remains.",
						formatBytes(cfg.AccountStorageCapBytes()), formatBytes(freeBytes))
				}
				reject(http.StatusRequestEntityTooLarge, limitMsg)
				return
			}
			_ = written

			if err := tmp.Close(); err != nil {
				removeTmp()
				reject(http.StatusInternalServerError, "Failed to write the temporary file: "+err.Error())
				return
			}
			if respondedNow() {
				removeTmp()
				part.Close()
				return
			}

			log.Printf("[Upload] '%s' staged at %s", filename, tmpPath)
			log.Printf("[Upload] Sending '%s' to Google Drive (%s)", filename, bestEmail)

			src, oerr := os.Open(tmpPath)
			if oerr != nil {
				removeTmp()
				reject(http.StatusInternalServerError, "Failed to write the temporary file: "+oerr.Error())
				return
			}
			if st, serr := os.Stat(tmpPath); serr == nil {
				uploaded, uerr := resumeUpload(ctx, svc, gdrive.File{
					Name:    filename,
					Parents: []string{uploadFolder},
				}, src, st.Size(), mimeType, "id, name, size, webContentLink")
				src.Close()
				if uerr != nil {
					if isQuotaExceeded(uerr) {
						pool.InvalidateQuota(bestEmail)
					}
					pool.HandleAuthError(bestEmail, uerr)
					removeTmp()
					log.Printf("[Upload] Google Drive upload failed: %v", uerr)
					fail(http.StatusInternalServerError, uerr.Error())
					return
				}

				pool.MarkInArchive(uploaded.Id)
				auditLog(cfg, "upload", filename+" -> "+bestEmail)
				removeTmp()
				log.Printf("[Upload] Finished '%s' (%d bytes) to %s", filename, st.Size(), bestEmail)
				succeed(uploadResponse{
					Status:      "success",
					AccountUsed: bestEmail,
					FileInfo: uploadFileInfo{
						ID:             uploaded.Id,
						Name:           uploaded.Name,
						Size:           uploaded.Size,
						WebContentLink: uploaded.WebContentLink,
					},
				})
			} else {
				src.Close()
				removeTmp()
				fail(http.StatusInternalServerError, "Failed to write the temporary file: "+serr.Error())
			}
			// Keep draining remaining multipart data so the client finishes
			// cleanly.
		}

		if !fileSeen && !respondedNow() {
			fail(http.StatusBadRequest, "No file was uploaded.")
		}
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

// resumeUpload performs a resumable (chunked) upload with known size
// (mirrors uploadType: 'resumable' in the original implementation). The Go client
// requires an io.ReaderAt — os.File satisfies it natively.
func resumeUpload(ctx context.Context, svc *gdrive.Service, meta gdrive.File, src *os.File, size int64, mimeType, fields string) (*gdrive.File, error) {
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
// (parity with busboy continuing after fail()).
func drainRest(mr *multipart.Reader) {
	go func() {
		deadline := time.Now().Add(120 * time.Second)
		for time.Now().Before(deadline) {
			part, err := mr.NextPart()
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(part, 256<<20))
			part.Close()
		}
	}()
}

// diskFreeBytes reports free bytes on the filesystem holding dir.
func diskFreeBytes(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}
