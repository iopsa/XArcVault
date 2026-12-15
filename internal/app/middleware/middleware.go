// Package middleware implements the HTTP middleware stack: exact-origin CORS,
// security headers, host restriction, Bearer/cookie auth and rate limiting.
//
// Trust model (see README "Security / trust model"):
//   - The panel is a single-admin app. The only browser origins trusted with
//     credentialed CORS are the exact origins enumerated in allowedOrigins:
//     https://<APP_DOMAIN>, https://api.<APP_DOMAIN> (and :8065), the exact
//     configured BACKEND_URL/AUTH_URL origins, and the panel on loopback at
//     the exact configured PORT. Sibling subdomains and other localhost
//     ports are NOT trusted — any other site running there must not be able
//     to make credentialed calls with the admin session cookie.
//   - A reverse proxy is trusted only when it connects from loopback.
//     X-Forwarded-For / X-Forwarded-Proto from any other peer are stripped
//     before routing, so they cannot spoof client IPs (rate limiting) or
//     the Secure-cookie decision.
package middleware

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"

	"xarchive/internal/app/config"
)

// M holds middleware state derived from config.
type M struct {
	cfg *config.Config
}

// New builds the middleware bundle.
func New(cfg *config.Config) *M {
	return &M{cfg: cfg}
}

// Wrap chains middlewares: strip untrusted forwarded headers -> CORS ->
// security headers -> host check -> routes.
func (m *M) Wrap(next http.Handler) http.Handler {
	return stripUntrustedForwarded(m.cors(m.securityHeaders(m.hostCheck(next))))
}

// NormalizeAppDomain canonicalises an APP_DOMAIN value: trims whitespace,
// strips any scheme/path/port the operator may have pasted in, lowercases,
// and removes leading/trailing dots. "https://Example.COM:8443/" becomes
// "example.com". It never returns a value containing characters that could
// break out of a CSP source list or a cookie Domain attribute; anything
// that does not look like a hostname yields "".
func NormalizeAppDomain(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if i := strings.Index(s, "://"); i != -1 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i != -1 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i != -1 {
		s = s[i+1:]
	}
	if !strings.HasPrefix(s, "[") {
		if i := strings.LastIndex(s, ":"); i != -1 {
			s = s[:i]
		}
	}
	s = strings.Trim(s, ".")
	if s == "" || strings.ContainsAny(s, " \t\r\n;,'\"<>\\^`{|}") {
		return ""
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return ""
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	return s
}

// appDomain is the normalised configured domain ("" if misconfigured).
func (m *M) appDomain() string {
	return NormalizeAppDomain(m.cfg.AppDomain())
}

// exactOrigin returns "scheme://host[:port]" for a configured URL, or ""
// when the value is empty or not a plain http(s) URL. Only the origin is
// ever used (CORS/CSP), so paths, userinfo and any injected separators in
// a settings value cannot leak into headers.
func exactOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := strings.ToLower(u.Host)
	if strings.ContainsAny(host, " \t\r\n;,'\"<>\\") {
		return ""
	}
	return scheme + "://" + host
}

// allowedOrigins enumerates every exact browser origin trusted with
// credentialed CORS. It is rebuilt per request because BACKEND_URL/AUTH_URL
// can change at runtime through the settings panel; the set is tiny.
func (m *M) allowedOrigins() map[string]bool {
	origins := map[string]bool{}
	if domain := m.appDomain(); domain != "" {
		origins["https://"+domain] = true
		origins["https://api."+domain] = true
		origins["https://api."+domain+":8065"] = true
	}
	for _, raw := range []string{m.cfg.BackendURL(), m.cfg.AuthURL()} {
		if o := exactOrigin(raw); o != "" {
			origins[o] = true
		}
	}
	// Panel on loopback, exact configured port only — other local services
	// on other ports must not inherit credentialed access.
	port := strings.TrimSpace(m.cfg.Port())
	if port != "" {
		origins["http://localhost:"+port] = true
		origins["http://127.0.0.1:"+port] = true
		origins["http://[::1]:"+port] = true
	}
	return origins
}

// cors answers credentialed CORS for exact allowlisted origins only.
// Disallowed origins get no Access-Control-Allow-Origin, so the browser
// blocks the response.
func (m *M) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Add("Vary", "Origin")
		if m.originAllowed(r, origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Step-Up-Password, X-Step-Up-Totp")
				w.Header().Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// originAllowed reports whether origin is an exact allowlisted origin, or
// the exact same origin as this request (scheme + Host header). Subdomain
// wildcards and any-port loopback are deliberately not allowed.
func (m *M) originAllowed(r *http.Request, origin string) bool {
	if m.allowedOrigins()[origin] {
		return true
	}
	scheme := "http"
	if IsSecureRequest(r) {
		scheme = "https"
	}
	return origin == scheme+"://"+strings.ToLower(strings.TrimSpace(r.Host))
}

// peerIsLoopback reports whether the direct TCP peer is a loopback address
// (the trusted reverse-proxy position).
func peerIsLoopback(r *http.Request) bool {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// IsSecureRequest reports whether the request arrived over HTTPS, directly
// or via a loopback reverse proxy asserting X-Forwarded-Proto: https.
// X-Forwarded-Proto from a non-loopback peer is ignored (and stripped by
// Wrap), so a directly exposed port cannot be talked into treating plain
// HTTP as HTTPS for the Secure-cookie / HSTS decisions. Handlers that set
// cookies should use this instead of reading the header themselves.
func IsSecureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if !peerIsLoopback(r) {
		return false
	}
	proto := r.Header.Get("X-Forwarded-Proto")
	if i := strings.Index(proto, ","); i != -1 {
		proto = proto[:i]
	}
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

// stripUntrustedForwarded removes proxy headers when the direct peer is not
// loopback, so downstream code can never be spoofed by a remote client
// sending its own X-Forwarded-For / X-Forwarded-Proto.
func stripUntrustedForwarded(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !peerIsLoopback(r) {
			r.Header.Del("X-Forwarded-For")
			r.Header.Del("X-Forwarded-Proto")
			r.Header.Del("X-Forwarded-Host")
			r.Header.Del("X-Real-IP")
		}
		next.ServeHTTP(w, r)
	})
}

// securityHeaders sets the response hardening headers. The CSP connect/frame
// sources include only the exact configured backend/auth origins (never a
// subdomain wildcard), rebuilt per request so settings changes apply.
func (m *M) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", m.csp())
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if IsSecureRequest(r) {
			// No includeSubDomains/preload: sibling subdomains may host
			// unrelated plain-HTTP services the operator still needs.
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/config.js" {
			// API responses carry account emails, settings and tickets;
			// they must never sit in a browser/proxy cache. Static asset
			// handlers set their own Cache-Control/ETag.
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (m *M) csp() string {
	extra := []string{}
	seen := map[string]bool{}
	for _, raw := range []string{m.cfg.BackendURL(), m.cfg.AuthURL()} {
		if o := exactOrigin(raw); o != "" && !seen[o] {
			seen[o] = true
			extra = append(extra, o)
		}
	}
	connect := "'self'"
	frame := "'self' blob:"
	if len(extra) > 0 {
		connect += " " + strings.Join(extra, " ")
		frame += " " + strings.Join(extra, " ")
	}
	return strings.Join([]string{
		"default-src 'self'",
		"img-src 'self' https: data: blob:",
		"media-src 'self' https: blob:",
		"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
		"font-src 'self' https://fonts.gstatic.com",
		"script-src 'self'",
		"connect-src " + connect,
		// PDF preview iframes the (possibly cross-origin) backend download.
		"frame-src " + frame,
		"frame-ancestors 'none'",
		"base-uri 'self'",
		"form-action 'self'",
		"object-src 'none'",
	}, "; ")
}

// hostCheck blocks direct IP / foreign-domain access. The panel may be
// served from the apex or any subdomain of APP_DOMAIN (same-origin use);
// cross-origin trust is the stricter exact-origin CORS list above.
func (m *M) hostCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !m.isAppHost(HostOnly(r.Host)) {
			jsonError(w, http.StatusForbidden, "Access denied: use the configured HTTPS application domain.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (m *M) isAppHost(host string) bool {
	if IsLoopbackHost(host) {
		return true
	}
	domain := m.appDomain()
	if domain == "" {
		return false
	}
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// IsLoopbackHost reports whether a Host header value (already stripped of
// its port by HostOnly) names this machine: localhost, 127.0.0.1, [::1],
// or empty (requests without a Host header).
func IsLoopbackHost(host string) bool {
	switch host {
	case "", "localhost", "127.0.0.1", "[::1]", "::1":
		return true
	}
	return false
}

// HostOnly strips the port and lowercases a Host header value, and removes
// a trailing dot ("example.com." == "example.com").
// Bracketed IPv6 hosts ([::1]:80) keep their brackets.
func HostOnly(host string) string {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "]"); i != -1 {
			return strings.ToLower(host[:i+1])
		}
		return strings.ToLower(host)
	}
	if i := strings.LastIndex(host, ":"); i != -1 {
		host = host[:i]
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// MaxBody caps the request body at limit bytes via http.MaxBytesReader.
// Apply it to every non-streaming write endpoint in the router; uploads get
// MaxUploadBytes plus multipart slack, downloads are GETs. Handlers reading
// past the cap get an error and the connection is closed by the server.
func MaxBody(limit int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil && limit > 0 {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// jsonError writes {"detail": ...} like the Express responses.
func jsonError(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"detail": detail})
}
