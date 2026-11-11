package handlers

import (
	"net/http"
	"strings"

	"archive-go/config"
	"archive-go/drive"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const driveScope = "https://www.googleapis.com/auth/drive"

// OAuthLogin mirrors GET /api/auth/google/login (server.js:750-778):
// requireAuth at the route level; generates a CSRF state HttpOnly cookie and
// returns the Google consent URL: {"url": ...}.
func OAuthLogin(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.ClientID() == "" || cfg.ClientSecret() == "" {
			writeErr(w, http.StatusInternalServerError, "client_id atau client_secret belum dikonfigurasi di oauth_config.json")
			return
		}
		state := randomHex(24)
		host := hostHeader(r)
		cookieDomain := ""
		if strings.HasSuffix(host, "."+cfg.AppDomain()) {
			cookieDomain = "." + cfg.AppDomain()
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "oauth_state",
			Value:    state,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   true,
			Domain:   cookieDomain,
			MaxAge:   600,
		})
		conf := &oauth2.Config{
			ClientID:     cfg.ClientID(),
			ClientSecret: cfg.ClientSecret(),
			RedirectURL:  cfg.RedirectURI(),
			Endpoint:     google.Endpoint,
			Scopes:       []string{driveScope},
		}
		// Parity: access_type=offline, prompt=consent, include_granted_scopes.
		authURL := conf.AuthCodeURL(state,
			oauth2.AccessTypeOffline,
			oauth2.SetAuthURLParam("prompt", "consent"),
			oauth2.SetAuthURLParam("include_granted_scopes", "true"),
		)
		writeJSON(w, http.StatusOK, map[string]string{"url": authURL})
	})
}
