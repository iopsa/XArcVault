package handlers

import (
	"net/http"
	"strings"
	"sync"

	"xarchive/internal/app/config"
	"xarchive/internal/app/drive"
)

// SearchFiles handles GET /api/search?q=... — archive-wide name search.
// Drive matches names across the whole account, so every hit is verified to
// live inside the archive subtree before it is returned.
func SearchFiles(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := strings.TrimSpace(r.URL.Query().Get("q"))
		if len(q) < 2 {
			writeErr(w, http.StatusBadRequest, "Search query must be at least 2 characters.")
			return
		}
		if len(q) > 200 {
			writeErr(w, http.StatusBadRequest, "Search query is too long.")
			return
		}
		client, err := pool.PrimaryClient()
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		query := "name contains '" + escapeDriveQueryValue(q) + "' and trashed = false"
		res, err := client.Files.List().
			Q(query).
			PageSize(200).
			Fields("nextPageToken, files(id, name, mimeType, size, modifiedTime, webContentLink, owners)").
			OrderBy("folder, name").
			Context(r.Context()).
			Do()
		if err != nil {
			pool.HandleAuthError(pool.PrimaryEmail(), err)
			writeErr(w, http.StatusInternalServerError, "Search failed: "+err.Error())
			return
		}

		// Verify ancestry in parallel; keep Drive's ordering.
		allowed := make([]bool, len(res.Files))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for i, f := range res.Files {
			wg.Add(1)
			go func(i int, id string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				allowed[i] = pool.IsWithinArchiveRoot(r.Context(), client, id, pool.PrimaryEmail())
			}(i, f.Id)
		}
		wg.Wait()

		items := make([]fileItem, 0, len(res.Files))
		for i, f := range res.Files {
			if allowed[i] {
				items = append(items, toFileItem(f))
			}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"query":     q,
			"files":     items,
			"truncated": res.NextPageToken != "",
		})
	})
}
