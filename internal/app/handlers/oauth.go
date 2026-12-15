package handlers

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"

	"xarchive/internal/app/config"
	"xarchive/internal/app/crypto"
	"xarchive/internal/app/drive"
	"xarchive/internal/app/middleware"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const driveScope = "https://www.googleapis.com/auth/drive"

// adminSessionToken extracts and verifies a full admin session (cookie
// or Bearer) for handlers whose route is not wrapped in RequireAuth —
// notably the OAuth callback, which Google redirects to. A download
// ticket (scope=download) or a revoked session never qualifies.
func adminSessionToken(cfg *config.Config, r *http.Request) (string, bool) {
	token := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		token = h[len("Bearer "):]
	} else if c, err := r.Cookie(middleware.SessionCookieName); err == nil {
		token = c.Value
	}
	if token == "" {
		return "", false
	}
	claims, err := crypto.Verify(cfg.SecretKey(), token)
	if err != nil || claims.Scope != "" || claims.Sub != "admin" ||
		claims.SessionVersion != cfg.SessionVersion() {
		return "", false
	}
	return token, true
}

// OAuth state/verifier cookies are HMAC-signed with the server secret
// and bound to the admin session that started the flow. A cookie
// planted by a subdomain (or transplanted from another browser/session)
// therefore cannot satisfy the callback: without the secret an attacker
// cannot forge the MAC, and a flow started under a different session
// does not verify under the victim's.
func oauthCookieMAC(cfg *config.Config, sessionToken, kind, value, other string) string {
	sessHash := sha256.Sum256([]byte(sessionToken))
	mac := hmac.New(sha256.New, []byte(cfg.SecretKey()))
	mac.Write([]byte("xarchive-oauth-v1\x00" + kind + "\x00"))
	mac.Write(sessHash[:])
	mac.Write([]byte("\x00" + value + "\x00" + other))
	return hex.EncodeToString(mac.Sum(nil))
}

func signOAuthCookie(cfg *config.Config, sessionToken, kind, value, other string) string {
	return value + "." + oauthCookieMAC(cfg, sessionToken, kind, value, other)
}

// verifyOAuthCookie splits a signed cookie value and checks its MAC in
// constant time. Returns the unsigned value.
func verifyOAuthCookie(cfg *config.Config, sessionToken, kind, signed, other string) (string, bool) {
	value, macHex, found := strings.Cut(signed, ".")
	if !found || value == "" || macHex == "" {
		return "", false
	}
	want := oauthCookieMAC(cfg, sessionToken, kind, value, other)
	if !hmac.Equal([]byte(macHex), []byte(want)) {
		return "", false
	}
	return value, true
}

// OAuthLogin mirrors GET /api/auth/google/login:
// requireAuth at the route level; generates a CSRF state HttpOnly cookie and
// returns the Google consent URL: {"url": ...}. The handler also
// verifies the session itself so the state can be bound to it.
func OAuthLogin(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.ClientID() == "" || cfg.ClientSecret() == "" {
			writeErr(w, http.StatusInternalServerError, "client_id or client_secret is not configured in oauth_config.json")
			return
		}
		sessionToken, ok := adminSessionToken(cfg, r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "Invalid token credentials")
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
		// The state is bound to this browser through an HttpOnly cookie; the
		// PKCE verifier travels in a second HttpOnly cookie so the callback can
		// prove the same client started the flow. Both are HMAC-signed and
		// bound to the admin session (see oauthCookieMAC).
		http.SetCookie(w, &http.Cookie{
			Name:     "oauth_state",
			Value:    signOAuthCookie(cfg, sessionToken, "state", state, verifier),
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   middleware.IsSecureRequest(r),
			MaxAge:   600,
		})
		http.SetCookie(w, &http.Cookie{
			Name:     "oauth_verifier",
			Value:    signOAuthCookie(cfg, sessionToken, "verifier", verifier, state),
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   middleware.IsSecureRequest(r),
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
		authOpts := []oauth2.AuthCodeOption{
			oauth2.AccessTypeOffline,
			oauth2.SetAuthURLParam("prompt", "consent"),
			oauth2.SetAuthURLParam("include_granted_scopes", "true"),
			oauth2.SetAuthURLParam("code_challenge", oauthChallenge(verifier)),
			oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		}
		if hint := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("login_hint"))); hint != "" && len(hint) <= 320 && emailRe.MatchString(hint) {
			authOpts = append(authOpts, oauth2.SetAuthURLParam("login_hint", hint))
		}
		authURL := conf.AuthCodeURL(state, authOpts...)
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
