// Package middleware implements the middleware stack of the original Node version:
// CORS allowlist (line 252-300), security headers (334-358), host
// restriction (360-368) and Bearer auth (404-418, 1144-1159).
package middleware

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"xarchive/internal/app/config"
)

// M holds middleware state derived from config.
type M struct {
	cfg            *config.Config
	allowedOrigins map[string]bool
}

// New builds the middleware bundle.
func New(cfg *config.Config) *M {
	return &M{
		cfg: cfg,
		allowedOrigins: map[string]bool{
			"https://" + cfg.APIHost():           true,
			"https://" + cfg.APIHost() + ":8065": true,
			"https://" + cfg.AppDomain():         true,
			"http://localhost":                   true,
			"http://127.0.0.1":                   true,
		},
	}
}

// Wrap chains middlewares in the same execution order as the original Node version:
// CORS -> security headers -> host check -> routes.
func (m *M) Wrap(next http.Handler) http.Handler {
	return m.cors(m.securityHeaders(m.hostCheck(next)))
}

// cors mirrors app.use(cors(customCallback)) — allowlist + same-origin,
// credentials:true; preflight answered inline.
func (m *M) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" {
			// No origin (curl, top-level navigation, mobile): no CORS needed.
			next.ServeHTTP(w, r)
			return
		}
		if m.originAllowed(r, origin) {
			w.Header().Add("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		// Disallowed origin: respond without ACAO (browser blocks it).
		w.Header().Add("Vary", "Origin")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// originAllowed mirrors corsOriginAllowed(): explicit allowlist, same host,
// or localhost/127.0.0.1 on any port.
func (m *M) originAllowed(r *http.Request, origin string) bool {
	if m.allowedOrigins[origin] {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	bare := u.Host
	if i := strings.LastIndex(bare, ":"); i != -1 {
		bare = bare[:i]
	}
	if bare == "localhost" || bare == "127.0.0.1" {
		return true
	}
	// Any host under the configured app domain is allowed: the admin panel
	// may be served from the apex or any subdomain.
	domain := strings.ToLower(m.cfg.AppDomain())
	bare = strings.ToLower(bare)
	return bare == domain || strings.HasSuffix(bare, "."+domain)
}

// securityHeaders mirrors the app.use middleware at the original implementation.
func (m *M) securityHeaders(next http.Handler) http.Handler {
	csp := strings.Join([]string{
		"default-src 'self'",
		"img-src 'self' https: data:",
		"media-src 'self' https: blob:",
		"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
		"font-src 'self' https://fonts.gstatic.com",
		"script-src 'self'",
		"connect-src 'self' https://" + m.cfg.APIHost() + " https://" + m.cfg.APIHost() + ":8065" +
			" https://*." + m.cfg.AppDomain() + " https://*." + m.cfg.AppDomain() + ":8065",
		"frame-ancestors 'none'",
		"base-uri 'self'",
		"form-action 'self'",
		"object-src 'none'",
	}, "; ")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", csp)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		next.ServeHTTP(w, r)
	})
}

// hostCheck mirrors the original implementation — block direct IP / foreign-domain access.
func (m *M) hostCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := HostOnly(r.Host)
		if !m.isAppHost(host) {
			jsonError(w, http.StatusForbidden, "Access denied: use the configured HTTPS application domain.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (m *M) isAppHost(host string) bool {
	if host == "localhost" || host == "127.0.0.1" || host == "" {
		return true
	}
	return host == m.cfg.AppDomain() || strings.HasSuffix(host, "."+m.cfg.AppDomain())
}

// HostOnly strips the port and lowercases a Host header value.
// Bracketed IPv6 hosts ([::1]:80) are handled without breaking the brackets.
func HostOnly(host string) string {
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "]"); i != -1 {
			return strings.ToLower(host[:i+1])
		}
		return strings.ToLower(host)
	}
	if i := strings.LastIndex(host, ":"); i != -1 {
		host = host[:i]
	}
	return strings.ToLower(host)
}

// jsonError writes {"detail": ...} like the Express responses.
func jsonError(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"detail": detail})
}
