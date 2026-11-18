package middleware

import (
	"context"
	"net/http"
	"strings"

	"xarchive/internal/app/config"
	"xarchive/internal/app/crypto"
)

type userKey struct{}

// UserFrom returns the authenticated subject ("admin"), if any.
func UserFrom(ctx context.Context) (string, bool) {
	u, ok := ctx.Value(userKey{}).(string)
	return u, ok
}

// RequireAuth mirrors server.js requireAuth (line 405-418).
func RequireAuth(cfg *config.Config) func(http.Handler) http.Handler {
	secret := cfg.SecretKey()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := r.Header.Get("Authorization")
			if h == "" || !strings.HasPrefix(h, "Bearer ") {
				jsonError(w, http.StatusUnauthorized, "Invalid token")
				return
			}
			claims, err := crypto.Verify(secret, h[len("Bearer "):])
			if err != nil {
				jsonError(w, http.StatusUnauthorized, "Invalid token credentials")
				return
			}
			ctx := context.WithValue(r.Context(), userKey{}, claims.Sub)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireDownloadAuth mirrors server.js requireDownloadAuth (line 1144-1159):
// Bearer token OR ?ticket= JWT bound to this fileId with scope=download.
func RequireDownloadAuth(cfg *config.Config) func(http.Handler) http.Handler {
	secret := cfg.SecretKey()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := r.Header.Get("Authorization")
			usesTicket := !strings.HasPrefix(h, "Bearer ")
			var token string
			if !usesTicket {
				token = h[len("Bearer "):]
			} else {
				token = r.URL.Query().Get("ticket")
			}
			if token == "" {
				jsonError(w, http.StatusUnauthorized, "Invalid token")
				return
			}
			claims, err := crypto.Verify(secret, token)
			if err != nil {
				jsonError(w, http.StatusUnauthorized, "Invalid token credentials")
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
