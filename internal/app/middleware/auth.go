package middleware

import (
	"context"
	"net/http"
	"strings"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/crypto"
)

type userKey struct{}

// SessionCookieName is the HttpOnly cookie carrying the admin session JWT
// on plain-HTTP (loopback development) requests. The panel never sees the
// token in JavaScript; Bearer auth stays available for API clients.
//
// On Secure (HTTPS) requests the cookie is instead named
// SecureSessionCookieName with the __Host- prefix: browsers then enforce
// Secure + Path=/ + no Domain attribute, so a sibling subdomain cannot
// plant or shadow the admin session cookie for this host. The plain name
// is the documented fallback for plain HTTP, where __Host- cookies are
// rejected by browsers (the prefix requires Secure); that fallback is only
// reachable on loopback/dev deployments because hostCheck + the trusted
// proxy model keep the production panel on HTTPS.
const SessionCookieName = "xarcvault_session"

// SecureSessionCookieName is the __Host--prefixed session cookie name used
// whenever the cookie is set with Secure (see SessionCookieName).
const SecureSessionCookieName = "__Host-xarcvault_session"

// HostPrefixedCookieName returns the cookie name to set for base: the
// __Host--prefixed form when the cookie will carry Secure (callers must
// also use Path=/ and no Domain, or browsers reject it), and the plain
// base name as the plain-HTTP fallback documented on SessionCookieName.
func HostPrefixedCookieName(base string, secure bool) string {
	if secure {
		return "__Host-" + base
	}
	return base
}

// SessionCookieNameFor returns the session cookie name matching a Secure
// decision for this request.
func SessionCookieNameFor(secure bool) string {
	return HostPrefixedCookieName(SessionCookieName, secure)
}

// CookieValue returns the value of the __Host--prefixed cookie for base
// when present, else the plain-named fallback. The prefixed cookie wins
// outright: a plain cookie planted via a sibling subdomain (Domain=
// attribute) must never shadow the host-locked one, so a present-but-
// invalid __Host- value does not fall through to the plain cookie.
//
// The plain fallback is accepted only on a non-secure request,
// mirroring the setter (login/oauth use IsSecureRequest to pick the
// name): on a secure app-domain request the legitimate cookie is
// always the __Host- form, so a plain cookie arriving there can
// only be a sibling-subdomain plant (Domain= attribute) or a stale
// leftover, and must not authenticate. Plain HTTP loopback dev,
// where browsers reject __Host- cookies, keeps the fallback.
func CookieValue(r *http.Request, base string) (string, bool) {
	if c, err := r.Cookie(HostPrefixedCookieName(base, true)); err == nil {
		return c.Value, true
	}
	if IsSecureRequest(r) {
		return "", false
	}
	if c, err := r.Cookie(base); err == nil {
		return c.Value, true
	}
	return "", false
}

// SessionCookieValue returns the session JWT from the session cookie
// (__Host- form preferred), without consulting the Authorization header.
func SessionCookieValue(r *http.Request) (string, bool) {
	return CookieValue(r, SessionCookieName)
}

// hasSessionCookie reports whether the request carries either form of the
// session cookie (ambient credential), for the CSRF check.
func hasSessionCookie(r *http.Request) bool {
	_, ok := SessionCookieValue(r)
	return ok
}

// bearerToken extracts a Bearer token, or "".
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return h[len("Bearer "):]
	}
	return ""
}

// sessionToken extracts the session JWT from the Authorization header or,
// failing that, the session cookie.
func sessionToken(r *http.Request) string {
	if tok := bearerToken(r); tok != "" {
		return tok
	}
	if v, ok := SessionCookieValue(r); ok {
		return v
	}
	return ""
}

// UserFrom returns the authenticated subject ("admin"), if any.
func UserFrom(ctx context.Context) (string, bool) {
	u, ok := ctx.Value(userKey{}).(string)
	return u, ok
}

// isAdminClaims reports whether verified claims are a full admin session.
// Download tickets carry scope=download and must never act as admin, even
// though they share the signing key and sub=admin.
func isAdminClaims(cfg *config.Config, claims *crypto.Claims) bool {
	return claims.Scope == "" && claims.Sub == "admin" &&
		claims.SessionVersion == cfg.SessionVersion() &&
		!cfg.IsTokenRevoked(claims.JTI)
}

// IsAdminRequest reports whether the request carries a valid full admin
// session (cookie or Bearer), without writing a response. It lets
// otherwise-public endpoints (e.g. /api/health) disclose detail only to
// the signed-in admin. Download tickets do not count.
func IsAdminRequest(cfg *config.Config, r *http.Request) bool {
	token := sessionToken(r)
	if token == "" {
		return false
	}
	claims, err := crypto.Verify(cfg.SecretKey(), token)
	return err == nil && isAdminClaims(cfg, claims)
}

// RequireAuth gates admin endpoints on a full admin session JWT (cookie or
// Bearer). Scoped tokens (download tickets) are rejected.
func RequireAuth(cfg *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := sessionToken(r)
			if token == "" {
				jsonError(w, http.StatusUnauthorized, "Invalid token")
				return
			}
			claims, err := crypto.Verify(cfg.SecretKey(), token)
			if err != nil || claims.Scope != "" || claims.Sub != "admin" {
				jsonError(w, http.StatusUnauthorized, "Invalid token credentials")
				return
			}
			// Session revocation: a bumped session_version invalidates
			// every token issued before it (cookie and Bearer alike);
			// the jti denylist invalidates one logged-out token.
			if claims.SessionVersion != cfg.SessionVersion() || cfg.IsTokenRevoked(claims.JTI) {
				jsonError(w, http.StatusUnauthorized, "Session revoked. Sign in again.")
				return
			}
			ctx := context.WithValue(r.Context(), userKey{}, claims.Sub)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireDownloadAuth accepts either a full admin session (any file) or a
// download ticket bound to this fileId with scope=download. The ticket may
// arrive via ?ticket= or the Authorization header; either way it is only
// valid for its own file. A stale/invalid session cookie does not block a
// valid ?ticket=.
//
// While the forced default-password change is pending, an admin
// session credential does NOT authorize downloads (the
// MustChangePasswordGate only wraps the auth() routes, and this
// route is not one of them — without this check a ChangeMe session
// could download any file whose ID it knew). A download ticket
// still passes: issuance is gated, so a live ticket was minted by
// a session that was allowed to use the panel.
func RequireDownloadAuth(cfg *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fileID := r.PathValue("file_id")
			mustChange := cfg.MustChangePassword()
			sawGatedAdmin := false
			cookieTok, _ := SessionCookieValue(r)
			candidates := []string{bearerToken(r), cookieTok, r.URL.Query().Get("ticket")}
			seen := map[string]bool{}
			for _, token := range candidates {
				if token == "" || seen[token] {
					continue
				}
				seen[token] = true
				claims, err := crypto.Verify(cfg.SecretKey(), token)
				if err != nil {
					continue
				}
				if isAdminClaims(cfg, claims) {
					if mustChange {
						sawGatedAdmin = true
						continue
					}
					next.ServeHTTP(w, r)
					return
				}
				// Tickets are bound to the issuing session:
				// sv must still be current (revoke-sessions /
				// password change bump it) and the session jti
				// must not be denylisted (logout). A ticket
				// without a jti is a legacy unbound ticket: it
				// would survive logout, so it is rejected
				// outright (issuance has required a jti since
				// the fail-closed ticket fix; TTL is 60s, so
				// no live ticket is affected).
				if claims.Scope == "download" && claims.Sub == "admin" && claims.FileID == fileID &&
					claims.JTI != "" &&
					claims.SessionVersion == cfg.SessionVersion() &&
					!cfg.IsTokenRevoked(claims.JTI) {
					next.ServeHTTP(w, r)
					return
				}
			}
			if sawGatedAdmin {
				jsonError(w, http.StatusForbidden,
					"The default password must be changed before using the panel. Change it in Settings.")
				return
			}
			jsonError(w, http.StatusUnauthorized, "Invalid token credentials")
		})
	}
}
