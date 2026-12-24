package middleware

import (
	"context"
	"net/http"
	"strings"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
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
const SessionCookieName = "drivestash_session"

// SecureSessionCookieName is the __Host--prefixed session cookie name used
// whenever the cookie is set with Secure (see SessionCookieName).
const SecureSessionCookieName = "__Host-drivestash_session"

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

// bearerToken extracts a Bearer token, or "". The scheme is
// case-insensitive (RFC 6750 auth-scheme names are), and the token
// may follow one or more spaces/tabs.
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	i := strings.IndexAny(h, " \t")
	if i <= 0 || !strings.EqualFold(h[:i], "Bearer") {
		return ""
	}
	return strings.TrimSpace(h[i+1:])
}

// sessionCandidates returns the presented session JWTs in preference
// order: Bearer first, then the session cookie. Authentication tries
// each in turn, so an invalid (or revoked) Bearer token does not
// shadow a valid cookie session — and vice versa a valid Bearer
// token still wins over the cookie, as before.
func sessionCandidates(r *http.Request) []string {
	var out []string
	if tok := bearerToken(r); tok != "" {
		out = append(out, tok)
	}
	if v, ok := SessionCookieValue(r); ok && v != "" {
		if len(out) == 0 || out[0] != v {
			out = append(out, v)
		}
	}
	return out
}

// domainOnlyBlocked reports whether admin_domain_only cuts this
// request off: the setting is on and the Host is a local host
// (IsLocalHost — the same definition the login gate and the panel
// shell gate use), so an existing loopback session cannot keep
// using the API after the gate is switched on, by any spelling the
// login gate would have blocked.
func domainOnlyBlocked(cfg *config.Config, r *http.Request) bool {
	if cfg == nil || !cfg.AdminDomainOnly() {
		return false
	}
	return IsLocalHost(hostOnlyFor(r))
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

// hasValidBearerAdmin reports whether the Authorization header
// carries a Bearer token that verifies as a full, unrevoked admin
// session. The CSRF check uses it: only a Bearer token that will
// actually authenticate the request (RequireAuth tries it first)
// makes the request non-ambient; an invalid one falls back to the
// cookie and stays subject to the origin check.
func (m *M) hasValidBearerAdmin(r *http.Request) bool {
	if m.cfg == nil {
		return false
	}
	tok := bearerToken(r)
	if tok == "" {
		return false
	}
	claims, err := crypto.Verify(m.cfg.SecretKey(), tok)
	return err == nil && isAdminClaims(m.cfg, claims)
}

// IsAdminRequest reports whether the request carries a valid full admin
// session (cookie or Bearer), without writing a response. It lets
// otherwise-public endpoints (e.g. /api/health) disclose detail only to
// the signed-in admin. Download tickets do not count. An invalid
// Bearer token does not shadow a valid cookie, and a loopback-host
// session does not count while admin_domain_only is on (the same
// gate RequireAuth applies), so health detail is not disclosed to a
// session the API would refuse.
func IsAdminRequest(cfg *config.Config, r *http.Request) bool {
	candidates := sessionCandidates(r)
	if len(candidates) == 0 {
		// The common health-probe case: no credential presented,
		// no config locks or host checks needed to say no.
		return false
	}
	if domainOnlyBlocked(cfg, r) {
		return false
	}
	for _, token := range candidates {
		claims, err := crypto.Verify(cfg.SecretKey(), token)
		if err == nil && isAdminClaims(cfg, claims) {
			return true
		}
	}
	return false
}

// RequireAuth gates admin endpoints on a full admin session JWT (cookie or
// Bearer). Scoped tokens (download tickets) are rejected.
//
// Candidates are tried Bearer-first, then cookie: an invalid or
// revoked Bearer token falls back to a valid cookie session instead
// of shadowing it. While admin_domain_only is on, a valid session
// presented on a loopback host is refused with 403 (the login/panel
// gate alone left pre-existing loopback sessions usable on the API
// until expiry); unauthenticated requests keep the usual 401, and
// domain-host sessions are unaffected.
//
// On success the Authorization header, when present, is rewritten to
// the canonical "Bearer <winning token>": handlers that re-extract
// the presented session (step-up recheck, ticket issuance, backup
// session key) parse only that exact form, so a lowercase scheme or
// a cookie-fallback win must not make them see a different (or no)
// session than the one that authenticated here.
func RequireAuth(cfg *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			candidates := sessionCandidates(r)
			if len(candidates) == 0 {
				jsonError(w, http.StatusUnauthorized, "Invalid token")
				return
			}
			sawRevoked := false
			for _, token := range candidates {
				claims, err := crypto.Verify(cfg.SecretKey(), token)
				if err != nil || claims.Scope != "" || claims.Sub != "admin" {
					continue
				}
				// Session revocation: a bumped session_version
				// invalidates every token issued before it
				// (cookie and Bearer alike); the jti denylist
				// invalidates one logged-out token. A revoked
				// candidate does not shadow a live one.
				if claims.SessionVersion != cfg.SessionVersion() || cfg.IsTokenRevoked(claims.JTI) {
					sawRevoked = true
					continue
				}
				if domainOnlyBlocked(cfg, r) {
					jsonError(w, http.StatusForbidden, "Access denied.")
					return
				}
				if _, present := r.Header["Authorization"]; present {
					r.Header.Set("Authorization", "Bearer "+token)
				}
				ctx := context.WithValue(r.Context(), userKey{}, claims.Sub)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			if sawRevoked {
				jsonError(w, http.StatusUnauthorized, "Session revoked. Sign in again.")
				return
			}
			jsonError(w, http.StatusUnauthorized, "Invalid token credentials")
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
// a session that was allowed to use the panel. The same split
// applies to admin_domain_only on a loopback host: the session
// credential is refused (RequireAuth's gate, applied here because
// this route is not wrapped in it), a ticket still passes.
func RequireDownloadAuth(cfg *config.Config) func(http.Handler) http.Handler {
	return RequireDownloadAuthWithMustChange(cfg, nil)
}

// RequireDownloadAuthWithMustChange is RequireDownloadAuth with the
// forced-change verdict supplied by mustChange instead of read
// from cfg alone. The effective verdict is cfg's persisted/override
// flag OR the handlers-level in-memory override (set when a legacy
// ChangeMe login could not persist the flag), and that override
// lives in the handlers package, which imports this one — so the
// router (server.go) wires the effective check in through here.
// A nil mustChange falls back to cfg.MustChangePassword.
func RequireDownloadAuthWithMustChange(cfg *config.Config, mustChange func() bool) func(http.Handler) http.Handler {
	if mustChange == nil {
		mustChange = cfg.MustChangePassword
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fileID := r.PathValue("file_id")
			// Gate verdicts are computed lazily, only when an
			// admin-session candidate actually presents: a
			// ticket-only download (the preview/range hot path)
			// pays neither config lock nor the wired-in
			// effective check, and an unauthenticated probe
			// learns nothing from gate timing. -1 = unknown.
			mustChangeState, domainBlockedState := -1, -1
			sawGatedAdmin := false
			sawDomainBlockedAdmin := false
			cookieTok, _ := SessionCookieValue(r)
			// Fixed-size array + linear dedup against the
			// earlier slots: three candidates never needed
			// the slice and map allocations this paid on
			// every download request. Order is unchanged
			// (Bearer, cookie, ?ticket=) and a duplicate
			// token is still verified only once.
			candidates := [3]string{bearerToken(r), cookieTok, r.URL.Query().Get("ticket")}
			for i, token := range candidates {
				if token == "" {
					continue
				}
				duplicate := false
				for _, earlier := range candidates[:i] {
					if earlier == token {
						duplicate = true
						break
					}
				}
				if duplicate {
					continue
				}
				claims, err := crypto.Verify(cfg.SecretKey(), token)
				if err != nil {
					continue
				}
				if isAdminClaims(cfg, claims) {
					if domainBlockedState < 0 {
						domainBlockedState = boolToInt(domainOnlyBlocked(cfg, r))
					}
					if domainBlockedState == 1 {
						sawDomainBlockedAdmin = true
						continue
					}
					if mustChangeState < 0 {
						mustChangeState = boolToInt(mustChange())
					}
					if mustChangeState == 1 {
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
			if sawDomainBlockedAdmin {
				jsonError(w, http.StatusForbidden, "Access denied.")
				return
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

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
