package handlers

import (
	"context"
	"log"
	"net/http"
	"time"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/drive"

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
}

// rootUnconfiguredResponse mirrors the unconfigured/no-account early return.
type rootUnconfiguredResponse struct {
	CurrentFolder string     `json:"current_folder"`
	IsRoot        bool       `json:"is_root"`
	Files         []fileItem `json:"files"`
	Message       string     `json:"message"`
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
			writeJSON(w, http.StatusOK, rootUnconfiguredResponse{
				CurrentFolder: target,
				IsRoot:        true,
				Files:         []fileItem{},
				Message:       "The archive root is not configured yet. Add a Google Drive folder ID in oauth_config.json.",
			})
			return
		}
		// Validate the shape before it reaches the Drive query (anti-injection).
		if !isValidDriveID(target) {
			writeErr(w, http.StatusBadRequest, "Invalid folder_id.")
			return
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
			writeJSON(w, http.StatusOK, rootUnconfiguredResponse{
				CurrentFolder: target,
				IsRoot:        target == cfg.RootFolderID(),
				Files:         []fileItem{},
				Message:       "No Google Drive account is connected yet. Sign in to the admin panel and connect a storage account.",
			})
			return
		}

		// The folder must be inside the archive subtree, not trashed, and
		// actually a folder.
		if status, detail, ok := checkDestFolder(r.Context(), cfg, pool, client, target, stamp); !ok {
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
		items := make([]fileItem, 0, 1000)
		pageToken := ""
		truncated := false
		for page := 0; page < maxPages; page++ {
			call := client.Files.List().
				Q(query).
				PageSize(1000).
				Fields("nextPageToken, files(id, name, mimeType, size, modifiedTime, webContentLink, owners)").
				OrderBy("folder, name")
			if pageToken != "" {
				call = call.PageToken(pageToken)
			}
			pageCtx, pageCancel := context.WithTimeout(r.Context(), 30*time.Second)
			res, err := call.Context(pageCtx).Do()
			pageCancel()
			if err != nil {
				pool.HandleAuthError(stamp, err)
				log.Printf("Failed to list folder %s: %v", target, err)
				writeErr(w, http.StatusInternalServerError, "Failed to load files.")
				return
			}
			for _, f := range res.Files {
				items = append(items, toFileItem(f))
			}
			if res.NextPageToken == "" {
				break
			}
			pageToken = res.NextPageToken
			if page == maxPages-1 {
				truncated = true
			}
		}
		current := target
		writeJSON(w, http.StatusOK, filesListResponse{
			CurrentFolder: current,
			IsRoot:        current == cfg.RootFolderID(),
			Files:         items,
			Truncated:     truncated,
		})
	})
}

// toFileItem mirrors the map in the original implementation.
func toFileItem(f *gdrive.File) fileItem {
	isFolder := f.MimeType == drive.FolderMimeType
	item := fileItem{
		ID:       f.Id,
		Name:     f.Name,
		IsFolder: isFolder,
		MimeType: f.MimeType,
	}
	if !isFolder && f.Size > 0 {
		size := f.Size
		item.Size = &size
	}
	if f.ModifiedTime != "" {
		mt := f.ModifiedTime
		item.ModifiedTime = &mt
	}
	if !isFolder && f.Id != "" && isDownloadableMime(f.MimeType) {
		// Google Workspace native types that files.export cannot
		// convert (Forms, Sites, Maps, ...) get no download_url:
		// offering one would only lead to a failed media download
		// (L11). Exportable native types and shortcuts keep theirs;
		// Download resolves/exports them.
		dl := "/api/download/" + f.Id
		item.DownloadURL = &dl
	}
	if len(f.Owners) > 0 && f.Owners[0] != nil && f.Owners[0].EmailAddress != "" {
		// Canonical (lowercased) so the panel can match the owner
		// against pooled account emails regardless of the casing
		// Drive reports.
		owner := drive.NormalizeAccountEmail(f.Owners[0].EmailAddress)
		item.Owner = &owner
	}
	return item
}
