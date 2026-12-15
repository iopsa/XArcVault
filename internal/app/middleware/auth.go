package middleware

import (
	"context"
	"net/http"
	"strings"

	"xarchive/internal/app/config"
	"xarchive/internal/app/crypto"
)

type userKey struct{}

// SessionCookieName is the HttpOnly cookie carrying the admin session JWT.
// The panel never sees the token in JavaScript; Bearer auth stays available
// for API clients.
const SessionCookieName = "xarchive_session"

// sessionToken extracts the session JWT from the Authorization header or,
// failing that, the session cookie.
func sessionToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return h[len("Bearer "):]
	}
	if c, err := r.Cookie(SessionCookieName); err == nil {
		return c.Value
	}
	return ""
}

// UserFrom returns the authenticated subject ("admin"), if any.
func UserFrom(ctx context.Context) (string, bool) {
	u, ok := ctx.Value(userKey{}).(string)
	return u, ok
}

// RequireAuth implements requireAuth (line 405-418).
func RequireAuth(cfg *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := sessionToken(r)
			if token == "" {
				jsonError(w, http.StatusUnauthorized, "Invalid token")
				return
			}
			claims, err := crypto.Verify(cfg.SecretKey(), token)
			if err != nil {
				jsonError(w, http.StatusUnauthorized, "Invalid token credentials")
				return
			}
			// Session revocation: a bumped session_version invalidates
			// every token issued before it (cookie and Bearer alike).
			if claims.SessionVersion != cfg.SessionVersion() {
				jsonError(w, http.StatusUnauthorized, "Session revoked. Sign in again.")
				return
			}
			ctx := context.WithValue(r.Context(), userKey{}, claims.Sub)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireDownloadAuth implements requireDownloadAuth (line 1144-1159):
// Bearer token OR ?ticket= JWT bound to this fileId with scope=download.
func RequireDownloadAuth(cfg *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := sessionToken(r)
			usesTicket := token == ""
			if usesTicket {
				token = r.URL.Query().Get("ticket")
			}
			if token == "" {
				jsonError(w, http.StatusUnauthorized, "Invalid token")
				return
			}
			claims, err := crypto.Verify(cfg.SecretKey(), token)
			if err != nil {
				jsonError(w, http.StatusUnauthorized, "Invalid token credentials")
				return
			}
			if !usesTicket && claims.SessionVersion != cfg.SessionVersion() {
				jsonError(w, http.StatusUnauthorized, "Session revoked. Sign in again.")
				return
			}
			if usesTicket {
				fileID := r.PathValue("file_id")
				if claims.Scope != "download" || claims.FileID != fileID {
					jsonError(w, http.StatusUnauthorized, "Invalid download ticket")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
