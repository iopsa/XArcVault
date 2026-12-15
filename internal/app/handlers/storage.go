package handlers

import (
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/drive"
)

// StorageStatus mirrors GET /api/storage/status: quota
// list for the whole pool; requires the admin Bearer token (wired at route).
func StorageStatus(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := pool.StorageStatus(r.Context())
		writeJSON(w, http.StatusOK, status)
	})
}

// DeleteAccount mirrors DELETE /api/storage/accounts/:email:
// removes only the locally stored OAuth credentials, never the Google account.
func DeleteAccount(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		email := strings.TrimSpace(r.PathValue("email"))
		email = strings.ToLower(email)

		if len(email) > 320 || !emailRe.MatchString(email) {
			writeErr(w, http.StatusBadRequest, "Invalid account email.")
			return
		}

		// Capture the grant for a best-effort revoke, but remove the local
		// copy FIRST: local removal must never depend on Google's revoke
		// endpoint being reachable or fast.
		var revokeRefresh, revokeAccess string
		tokens, tokErr := pool.ReadTokensErr()
		if tokErr != nil {
			log.Printf("Failed to read OAuth credentials for account removal: %v", tokErr)
			writeErr(w, http.StatusInternalServerError, "Failed to read stored account credentials.")
			return
		}
		for key, rec := range tokens {
			if strings.ToLower(key) == email {
				revokeRefresh, revokeAccess = rec.RefreshToken, rec.Token
				break
			}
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
		// Local copy is gone; revoke the grant in the background so a slow
		// or dead Google endpoint cannot delay or block the removal.
		go revokeOAuthToken(revokeRefresh, revokeAccess)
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

// revokeOAuthToken asks Google to invalidate the grant. The refresh token is
// preferred (revoking it drops the whole grant); the access token is the
// fallback. Failures are logged only: the local token is removed regardless,
// so a token Google already discarded cannot block the admin action.
func revokeOAuthToken(refreshToken, accessToken string) {
	token := refreshToken
	if token == "" {
		token = accessToken
	}
	if token == "" {
		return
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.PostForm("https://oauth2.googleapis.com/revoke", url.Values{"token": {token}})
	if err != nil {
		log.Printf("Failed to revoke the Google token: %v", err)
		return
	}
	defer func() {
		drainBounded(resp.Body, 64<<10)
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		log.Printf("Google menolak revoke token (status %d); token lokal tetap dihapus.", resp.StatusCode)
	}
}
