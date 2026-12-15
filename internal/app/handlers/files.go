package handlers

import (
	"net/http"

	"xarchive/internal/app/config"
	"xarchive/internal/app/drive"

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
	ThumbnailURL *string `json:"thumbnail_url,omitempty"`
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

		client, err := pool.PrimaryClient()
		if err != nil {
			writeJSON(w, http.StatusOK, rootUnconfiguredResponse{
				CurrentFolder: target,
				IsRoot:        true,
				Files:         []fileItem{},
				Message:       "No Google Drive account is connected yet. Sign in to the admin panel and connect a storage account.",
			})
			return
		}

		// The folder must be inside the archive subtree.
		allowed, err := isWithinArchiveRootChecked(r.Context(), pool, client, target, pool.PrimaryEmail())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to verify the folder: "+err.Error())
			return
		}
		if !allowed {
			writeErr(w, http.StatusForbidden, "Folder is outside the archive.")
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
				Fields("nextPageToken, files(id, name, mimeType, size, modifiedTime, webContentLink, owners, thumbnailLink)").
				OrderBy("folder, name").
				Context(r.Context())
			if pageToken != "" {
				call = call.PageToken(pageToken)
			}
			res, err := call.Do()
			if err != nil {
				pool.HandleAuthError(pool.PrimaryEmail(), err)
				writeErr(w, http.StatusInternalServerError, "Failed to load files: "+err.Error())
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
	isFolder := f.MimeType == "application/vnd.google-apps.folder"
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
	if !isFolder && f.Id != "" {
		dl := "/api/download/" + f.Id
		item.DownloadURL = &dl
	}
	if f.ThumbnailLink != "" {
		thumb := f.ThumbnailLink
		item.ThumbnailURL = &thumb
	}
	if len(f.Owners) > 0 && f.Owners[0] != nil && f.Owners[0].EmailAddress != "" {
		owner := f.Owners[0].EmailAddress
		item.Owner = &owner
	}
	return item
}
