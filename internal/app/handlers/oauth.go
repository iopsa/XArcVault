package handlers

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"

	"xarchive/internal/app/config"
	"xarchive/internal/app/drive"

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
		state, err := randomHex(24)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to generate OAuth state")
			return
		}
		verifier, err := randomOAuthVerifier()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to generate PKCE verifier")
			return
		}
		host := hostHeader(r)
		cookieDomain := ""
		if strings.HasSuffix(host, "."+cfg.AppDomain()) {
			cookieDomain = "." + cfg.AppDomain()
		}
		// The state is bound to this browser through an HttpOnly cookie; the
		// PKCE verifier travels in a second HttpOnly cookie so the callback can
		// prove the same client started the flow.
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
		http.SetCookie(w, &http.Cookie{
			Name:     "oauth_verifier",
			Value:    verifier,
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
		// PKCE S256 is added so a leaked auth code cannot be exchanged without
		// the verifier held in the admin browser cookie.
		authURL := conf.AuthCodeURL(state,
			oauth2.AccessTypeOffline,
			oauth2.SetAuthURLParam("prompt", "consent"),
			oauth2.SetAuthURLParam("include_granted_scopes", "true"),
			oauth2.SetAuthURLParam("code_challenge", oauthChallenge(verifier)),
			oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		)
		writeJSON(w, http.StatusOK, map[string]string{"url": authURL})
	})
}

// randomOAuthVerifier returns a PKCE code_verifier (RFC 7636): 32 random bytes
// as base64url, which lands inside the 43-128 character range.
func randomOAuthVerifier() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// oauthChallenge returns the S256 code_challenge for a verifier.
func oauthChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
