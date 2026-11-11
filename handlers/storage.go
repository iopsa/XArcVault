package handlers

import (
	"log"
	"net/http"
	"strings"

	"archive-go/config"
	"archive-go/drive"
)

// StorageStatus mirrors GET /api/storage/status (server.js:871-883): quota
// list for the whole pool; requires the admin Bearer token (wired at route).
func StorageStatus(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := pool.StorageStatus(r.Context())
		writeJSON(w, http.StatusOK, status)
	})
}

// DeleteAccount mirrors DELETE /api/storage/accounts/:email (server.js:887-914):
// removes only the locally stored OAuth credentials, never the Google account.
func DeleteAccount(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		email := strings.TrimSpace(r.PathValue("email"))
		email = strings.ToLower(email)

		if len(email) > 320 || !emailRe.MatchString(email) {
			writeErr(w, http.StatusBadRequest, "Invalid account email.")
			return
		}

		err := pool.MutateTokens(func(data map[string]drive.TokenRecord) error {
			for key := range data {
				if strings.ToLower(key) == email {
					delete(data, key)
					return nil
				}
			}
			return &accountNotFound{}
		})
		if err != nil {
			if _, ok := err.(*accountNotFound); ok {
				writeErr(w, http.StatusNotFound, "OAuth account not found in the storage pool.")
				return
			}
			log.Printf("Failed to read OAuth credentials for account removal: %v", err)
			writeErr(w, http.StatusInternalServerError, "Failed to update stored account credentials.")
			return
		}

		if err := pool.Load(r.Context()); err != nil {
			log.Printf("Google Storage pool init FAILED: %v", err)
		}
		log.Printf("OAuth account removed from storage pool: %s", email)
		writeJSON(w, http.StatusOK, map[string]string{
			"message": "Account removed from the storage pool.",
			"email":   email,
		})
	})
}

// accountNotFound signals the 404 path inside MutateTokens.
type accountNotFound struct{}

func (e *accountNotFound) Error() string { return "OAuth account not found in the storage pool." }
