package handlers

import (
	"net/http"
	"strings"

	"xarchive/internal/app/config"
)

// UpdateOAuthCredentials mirrors POST /api/admin/oauth/credentials: validates
// the format and stores the three OAuth fields via config.ApplyOAuthCredentials.
// An empty client_secret keeps the stored secret, matching the settings panel.
// Changing OAuth credentials requires step-up proof (step_up_password /
// step_up_totp body fields or X-Step-Up-* headers; see login.go).
func UpdateOAuthCredentials(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		if !verifyStepUp(cfg, w, r, body, true) {
			return
		}

		clientID := strings.TrimSpace(body["client_id"])
		if clientID == "" || !strings.HasSuffix(clientID, ".apps.googleusercontent.com") || len(clientID) > 512 {
			writeErr(w, http.StatusBadRequest, "A valid Google OAuth client ID is required.")
			return
		}

		clientSecret := body["client_secret"]
		if len(clientSecret) > 256 {
			writeErr(w, http.StatusBadRequest, "Google OAuth client secret is too long.")
			return
		}

		redirectURI := strings.TrimSpace(body["redirect_uri"])
		if redirectURI == "" || !validRedirectURI(redirectURI) {
			writeErr(w, http.StatusBadRequest, "A valid HTTPS redirect URI is required.")
			return
		}

		if err := cfg.ApplyOAuthCredentials(clientID, clientSecret, redirectURI); err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to write the config file: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
}
