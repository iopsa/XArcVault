// Package middleware implements the HTTP middleware stack: exact-origin CORS,
// security headers, host restriction, Bearer/cookie auth and rate limiting.
//
// Trust model (see README "Security / trust model"):
//   - The panel is a single-admin app. The only browser origins trusted with
//     credentialed CORS are the exact origins enumerated in allowedOrigins:
//     https://<APP_DOMAIN>, the exact configured BACKEND_URL/AUTH_URL
//     origins, and the panel on loopback at
//     the exact configured PORT. Sibling subdomains and other localhost
//     ports are NOT trusted — any other site running there must not be able
//     to make credentialed calls with the admin session cookie.
//     api.<APP_DOMAIN> (with or without :8065) is trusted only when it is
//     actually configured as BACKEND_URL/AUTH_URL, never by default.
//   - A reverse proxy is trusted only when it connects from loopback.
//     CF-Connecting-IP / X-Forwarded-For / X-Forwarded-Proto from any
//     other peer are stripped before routing, so they cannot spoof
//     client IPs (rate limiting, audit) or the Secure-cookie decision.
package middleware

import (
	"encoding/json"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"xarcvault/internal/app/config"
)

// M holds middleware state derived from config.
type M struct {
	cfg *config.Config
}

// New builds the middleware bundle.
func New(cfg *config.Config) *M {
	return &M{cfg: cfg}
}

// Wrap chains middlewares: strip untrusted forwarded headers ->
// security headers -> CORS -> host check -> CSRF check -> routes.
// Security headers sit OUTSIDE CORS so a CORS preflight (answered by
// the cors layer without reaching the routes) still carries CSP /
// nosniff / framing / HSTS; CSRF semantics are unchanged (preflights
// are OPTIONS, which the CSRF check never blocked).
func (m *M) Wrap(next http.Handler) http.Handler {
	return stripUntrustedForwarded(m.securityHeaders(m.cors(m.hostCheck(m.csrf(next)))))
}

// csrf blocks cross-site request forgery against the ambient session
// cookie. SameSite=Lax alone is not enough: it still sends the cookie on
// same-site (sibling subdomain) POSTs, and a form POST from any site that
// somehow gets the cookie attached must not mutate state.
//
// The check applies only when the request actually relies on the cookie:
// a mutating method, a session cookie present, and no Bearer token (Bearer
// is not ambient — a cross-site form cannot attach it). Verdicts, in order:
//   - Origin present: it must be an exact allowlisted/same origin (the
//     same set CORS trusts with credentials). "null" and unparseable
//     origins are rejected.
//   - No Origin: Sec-Fetch-Site must be same-origin or none (browser-
//     initiated navigation/typing); same-site and cross-site are rejected.
//   - Neither header: fall back to Referer when present (its origin must
//     be allowlisted); with no browser provenance headers at all the
//     request is treated as a non-browser API client and allowed, since
//     browsers always send Origin on mutating requests.
func (m *M) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isMutatingMethod(r.Method) || bearerToken(r) != "" || !hasSessionCookie(r) {
			next.ServeHTTP(w, r)
			return
		}
		if !m.csrfOriginOK(r) {
			jsonError(w, http.StatusForbidden, "Cross-site request blocked.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

func (m *M) csrfOriginOK(r *http.Request) bool {
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		return m.originAllowed(r, origin)
	}
	if site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); site != "" {
		return site == "same-origin" || site == "none"
	}
	if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
		u, err := url.Parse(referer)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return false
		}
		return m.originAllowed(r, strings.ToLower(u.Scheme)+"://"+strings.ToLower(u.Host))
	}
	return true
}

// NormalizeAppDomain canonicalises an APP_DOMAIN value: trims whitespace
// and U+FEFF (config.TrimIdentifier, mirroring config.normalizeAppDomain),
// strips any scheme/path/port the operator may have pasted in, lowercases,
// and removes leading/trailing dots. "https://Example.COM:8443/" becomes
// "example.com". It never returns a value containing characters that could
// break out of a CSP source list or a cookie Domain attribute; anything
// that does not look like a hostname yields "".
func NormalizeAppDomain(raw string) string {
	s := config.TrimIdentifier(strings.ToLower(raw))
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
		// Deliberately NO blanket https://api.<domain>[:8065] trust:
		// that host is credentialed only when the operator actually
		// configured it as BACKEND_URL/AUTH_URL (added just below).
		// A default-trusted api subdomain the operator may not even
		// control (dangling DNS, another tenant) must not inherit
		// credentialed access to the admin session.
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
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Step-Up-Password, X-Step-Up-Password-B64, X-Step-Up-Totp")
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

// originAllowed reports whether origin may make credentialed calls /
// pass the CSRF origin check. Two ways in:
//
//   - exact allowlisted origin (allowedOrigins), or
//   - exact same origin as this request, but ONLY on an app-domain
//     host over https (apex or a subdomain the panel is served from,
//     any port: a same-origin page needs no CORS grant, and the CSRF
//     check must accept the panel's own origin on whichever app host
//     serves it).
//
// The previous fallback accepted origin == scheme://<Host header>
// for ANY Host, which is a tautology an attacker controls end to end
// when connecting directly (Origin: https://evil.com + Host:
// evil.com earned a credentialed CORS grant / CSRF pass before the
// host check ran). Loopback and configured origins need no fallback:
// they are already exact entries in allowedOrigins, port included, so
// another local service's port stays untrusted.
func (m *M) originAllowed(r *http.Request, origin string) bool {
	if m.allowedOrigins()[origin] {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	host := HostOnly(u.Host)
	if IsLoopbackHost(host) || !m.isAppHost(host) {
		return false
	}
	return hostPortKey(u.Host) == hostPortKey(r.Host)
}

// hostPortKey normalises a host[:port] for exact same-origin
// comparison: lowercased host (trailing dot removed via HostOnly)
// plus the port, with the https default port 443 spelled as absent
// (an Origin header never carries :443, a proxied Host header may).
func hostPortKey(hostport string) string {
	host := HostOnly(hostport)
	port := ""
	rest := strings.TrimSpace(hostport)
	if strings.HasPrefix(rest, "[") {
		if i := strings.Index(rest, "]"); i != -1 && strings.HasPrefix(rest[i+1:], ":") {
			port = rest[i+2:]
		}
	} else if i := strings.LastIndex(rest, ":"); i != -1 {
		port = rest[i+1:]
	}
	if port == "443" {
		port = ""
	}
	if port == "" {
		return host
	}
	return host + ":" + port
}

// IsSecureRequest reports whether the request must be treated as
// HTTPS for the Secure-cookie / HSTS decisions. True when:
//
//   - it arrived over TLS directly, or
//   - the Host is a non-loopback host. Inside Wrap the host check
//     only lets APP_DOMAIN hosts (apex/subdomains) and loopback
//     through, so a non-loopback Host here IS the app domain, and
//     the panel on its public domain is HTTPS-only by deployment:
//     Secure cookies and HSTS are forced regardless of what
//     X-Forwarded-Proto claims (a proxy/tunnel that forgets or
//     downgrades the header must not mint a non-Secure session
//     cookie on the public domain). Handlers that set cookies
//     should use this (or IsSecureRequestFor) instead of reading
//     headers themselves, or
//   - a loopback reverse proxy asserts X-Forwarded-Proto: https.
//     Only the LAST list entry is trusted: it is the one appended
//     by the loopback proxy for the hop it actually received (e.g.
//     nginx $proxy_add_x_forwarded_proto). Earlier entries are
//     whatever the client sent the proxy and can be spoofed
//     ("https" prepended to a plain-HTTP request must not mint
//     Secure cookies / HSTS over HTTP). Multi-line headers are
//     joined in wire order first. X-Forwarded-Proto from a
//     non-loopback peer is ignored (and stripped by Wrap).
//
// IsSecureRequestFor is the config-exact variant: it forces Secure
// only for hosts under the configured APP_DOMAIN instead of any
// non-loopback Host, for callers outside Wrap's host-check invariant.
func IsSecureRequest(r *http.Request) bool {
	return secureRequest(r, "", true)
}

// IsSecureRequestFor is IsSecureRequest with the forced-Secure host
// check scoped to cfg's APP_DOMAIN (apex + subdomains).
func IsSecureRequestFor(cfg *config.Config, r *http.Request) bool {
	if cfg == nil {
		return IsSecureRequest(r)
	}
	return secureRequest(r, NormalizeAppDomain(cfg.AppDomain()), false)
}

// isSecureRequest is the M-bound form used for HSTS.
func (m *M) isSecureRequest(r *http.Request) bool {
	return secureRequest(r, m.appDomain(), false)
}

func secureRequest(r *http.Request, domain string, anyNonLoopbackHost bool) bool {
	if r.TLS != nil {
		return true
	}
	host := HostOnly(r.Host)
	if !IsLoopbackHost(host) && !strings.HasPrefix(host, "\x00") {
		if anyNonLoopbackHost {
			return true
		}
		if domain != "" && (host == domain || strings.HasSuffix(host, "."+domain)) {
			return true
		}
	}
	if !peerIsLoopback(r) {
		return false
	}
	proto := joinedHeader(r, "X-Forwarded-Proto")
	if i := strings.LastIndex(proto, ","); i != -1 {
		proto = proto[i+1:]
	}
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

// stripUntrustedForwarded removes proxy headers when the direct peer
// is not loopback, so downstream code can never be spoofed by a
// remote client sending its own CF-Connecting-IP / X-Forwarded-For /
// X-Forwarded-Proto. It is the outermost layer in Wrap, ahead of
// every consumer (CORS, CSRF, rate limiting, audit, cookie flags).
func stripUntrustedForwarded(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !peerIsLoopback(r) {
			r.Header.Del("CF-Connecting-IP")
			r.Header.Del("X-Forwarded-For")
			r.Header.Del("X-Forwarded-Proto")
			r.Header.Del("X-Forwarded-Host")
			r.Header.Del("X-Real-IP")
			r.Header.Del("Forwarded")
		}
		next.ServeHTTP(w, r)
	})
}

// securityHeaders sets the response hardening headers. The CSP connect/frame
// sources include only the exact configured backend/auth origins (never a
// subdomain wildcard), rebuilt per request so settings changes apply.
//
// Framing is denied everywhere except a successful inline preview
// response: the panel iframes the PDF preview (GET
// /api/download/{file_id}?inline=1), and X-Frame-Options: DENY /
// frame-ancestors 'none' blocked that iframe outright. The relaxation
// is applied by inlinePreviewWriter only when the download handler
// actually serves the file inline (200/206 with an inline
// Content-Disposition), so attachment downloads, the panel itself,
// and inline requests that fail auth/ticket-scope or lookup keep
// DENY / 'none'. Ticket scope is still enforced by
// RequireDownloadAuth before the handler runs; framing headers only
// decide which origins may embed a response the requester was already
// authorized to fetch.
func (m *M) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", m.csp("'none'"))
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", permissionsPolicy)
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		// CORP same-origin: no other site may embed panel/API/static
		// responses as no-cors subresources. The one legitimate
		// cross-origin embed, a split-deployment inline preview
		// (panel origin <img>/<video>/iframe of a backend-origin
		// download), is relaxed to same-site by inlinePreviewWriter
		// on a successful inline response, mirroring frame-ancestors.
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		// COEP credentialless (not require-corp): cross-origin
		// subresources load without credentials instead of being
		// blocked for lack of CORP, so the split-deployment preview
		// (ticket in the URL, no cookie needed) and its PDF iframe
		// keep working while cross-origin embedding still cannot
		// ride the admin session cookie.
		h.Set("Cross-Origin-Embedder-Policy", "credentialless")
		if m.isSecureRequest(r) {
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
		if isInlinePreviewRequest(r) {
			w = &inlinePreviewWriter{ResponseWriter: w, m: m}
		}
		next.ServeHTTP(w, r)
	})
}

// isInlinePreviewRequest reports whether r has the shape of the
// panel's inline preview fetch: GET /api/download/{file_id} with
// inline=1 (the exact check the download handler makes). The ticket
// sub-route and every other path are excluded, so inline=1 elsewhere
// never relaxes framing.
func isInlinePreviewRequest(r *http.Request) bool {
	if r.Method != http.MethodGet || r.URL.Query().Get("inline") != "1" {
		return false
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/api/download/")
	return ok && rest != "" && !strings.Contains(rest, "/")
}

// inlinePreviewWriter relaxes framing at WriteHeader time, but only
// for a response that really is an inline preview: a 200/206 whose
// Content-Disposition is inline. Error responses (401 ticket-scope,
// 404, 416, 502, ...) and any attachment disposition keep the DENY /
// frame-ancestors 'none' defaults securityHeaders already set.
type inlinePreviewWriter struct {
	http.ResponseWriter
	m           *M
	wroteHeader bool
}

func (w *inlinePreviewWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		// Informational response: headers are not final yet.
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if !w.wroteHeader {
		w.wroteHeader = true
		if (code == http.StatusOK || code == http.StatusPartialContent) &&
			isInlineDisposition(w.Header().Get("Content-Disposition")) {
			h := w.Header()
			h.Set("X-Frame-Options", "SAMEORIGIN")
			h.Set("Content-Security-Policy", w.m.csp(w.m.frameAncestors()))
			// Split panel/backend origins are same-site, so this
			// still blocks cross-site embedding of ticketed content
			// while letting the panel origin load the preview.
			h.Set("Cross-Origin-Resource-Policy", "same-site")
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *inlinePreviewWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// Flush sends headers (applying the framing decision first) before
// flushing, so a handler that flushes before an explicit WriteHeader
// cannot bypass the check via the underlying writer.
func (w *inlinePreviewWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap lets http.ResponseController reach Flush/Hijack/deadlines on
// the underlying writer (the download handler sets write deadlines).
func (w *inlinePreviewWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// isInlineDisposition reports whether a Content-Disposition header
// value's disposition type is inline ("inline; filename=...").
func isInlineDisposition(v string) bool {
	kind, _, _ := strings.Cut(v, ";")
	return strings.EqualFold(strings.TrimSpace(kind), "inline")
}

// frameAncestors is the frame-ancestors source list for an inline
// preview response: 'self' (single-origin panel, and the backend
// origin itself) plus every exact panel origin trusted with
// credentialed CORS, so a split deployment (panel on the apex or
// AUTH_URL host framing a download from the BACKEND_URL/api host)
// still renders. No subdomain wildcard: a sibling subdomain must not
// be able to frame a ticketed preview. Sorted for determinism.
func (m *M) frameAncestors() string {
	origins := make([]string, 0, len(m.allowedOrigins()))
	for origin := range m.allowedOrigins() {
		origins = append(origins, origin)
	}
	sort.Strings(origins)
	if len(origins) == 0 {
		return "'self'"
	}
	return "'self' " + strings.Join(origins, " ")
}

// permissionsPolicy disables every powerful feature the panel does
// not use. clipboard-write, fullscreen and picture-in-picture stay
// available to the panel itself (copy-link buttons, video/PDF
// preview); everything else, including autoplay (previews are
// user-started) and encrypted-media, is off for all origins.
const permissionsPolicy = "accelerometer=(), autoplay=(), bluetooth=(), " +
	"camera=(), clipboard-read=(), clipboard-write=(self), " +
	"display-capture=(), encrypted-media=(), fullscreen=(self), " +
	"geolocation=(), gyroscope=(), hid=(), idle-detection=(), " +
	"magnetometer=(), microphone=(), midi=(), payment=(), " +
	"picture-in-picture=(self), publickey-credentials-get=(), " +
	"screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=()"

// csp builds the Content-Security-Policy. Sources are 'self' plus
// only the exact configured backend/auth origins (never a subdomain
// wildcard, never blanket https:): the preview <img>/<video>/<audio>
// and PDF iframe load from BACKEND_URL + the download path, so the
// configured origins are the complete cross-origin set. style-src
// carries no 'unsafe-inline': the panel markup uses no style
// attributes or <style> elements (dynamic widths/colours go through
// CSSOM el.style.*, which CSP does not govern), and the one page
// with inline styles (the OAuth callback) overrides this CSP with
// its own. Rebuilt per request so settings changes apply.
func (m *M) csp(frameAncestors string) string {
	extra := []string{}
	seen := map[string]bool{}
	for _, raw := range []string{m.cfg.BackendURL(), m.cfg.AuthURL()} {
		if o := exactOrigin(raw); o != "" && !seen[o] {
			seen[o] = true
			extra = append(extra, o)
		}
	}
	withExtra := func(base string) string {
		if len(extra) > 0 {
			return base + " " + strings.Join(extra, " ")
		}
		return base
	}
	return strings.Join([]string{
		"default-src 'self'",
		"img-src " + withExtra("'self' data: blob:"),
		"media-src " + withExtra("'self' blob:"),
		"style-src 'self'",
		"font-src 'self'",
		"script-src 'self'",
		"connect-src " + withExtra("'self'"),
		// PDF preview iframes the (possibly cross-origin) backend download.
		"frame-src " + withExtra("'self' blob:"),
		"frame-ancestors " + frameAncestors,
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

// validHostPort reports whether port is a usable TCP port spelling
// (digits only, 1-65535; leading zeros tolerated).
func validHostPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
		n = n*10 + int(port[i]-'0')
	}
	return n >= 1 && n <= 65535
}

// HostOnly strips the port and lowercases a Host header value, and removes
// a trailing dot ("example.com." == "example.com").
// Bracketed IPv6 hosts ([::1]:80) keep their brackets.
//
// The parse is strict: a bracketed host must contain an IPv6 literal
// (optional %zone) and may be followed only by nothing or
// ":<valid port>"; an unbracketed host may carry at most one
// ":<valid port>" suffix. Anything else ("[::1]evil", "[::1]:99999",
// "[127.0.0.1]", "example.com:bad", "example.com:", "a:b:c", "::1")
// returns an invalid sentinel that can never equal a loopback name,
// parse as a loopback IP, or match an APP_DOMAIN suffix — previously
// "[::1]anything" collapsed to "[::1]" and passed the host check as
// loopback, and unbracketed "::1" read as loopback downstream.
func HostOnly(host string) string {
	host = strings.TrimSpace(host)
	lower := strings.ToLower(host)
	invalid := "\x00invalid-host:" + lower
	if strings.HasPrefix(host, "[") {
		i := strings.Index(host, "]")
		if i == -1 || !validBracketedIPv6(lower[1:i]) {
			return invalid
		}
		suffix := host[i+1:]
		if suffix == "" {
			return lower[:i+1]
		}
		if strings.HasPrefix(suffix, ":") && validHostPort(suffix[1:]) {
			return lower[:i+1]
		}
		return invalid
	}
	if strings.ContainsAny(host, "[]") {
		return invalid
	}
	if i := strings.LastIndex(host, ":"); i != -1 {
		if strings.Contains(host[:i], ":") || !validHostPort(host[i+1:]) {
			return invalid
		}
		host = host[:i]
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// validBracketedIPv6 reports whether inner (lowercased, brackets
// stripped) is an IPv6 literal with an optional zone ID
// ("fe80::1%25eth0" as it appears in a Host header, or "%eth0").
func validBracketedIPv6(inner string) bool {
	if i := strings.Index(inner, "%"); i != -1 {
		zone := strings.TrimPrefix(inner[i+1:], "25")
		if zone == "" {
			return false
		}
		for j := 0; j < len(zone); j++ {
			c := zone[j]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
				c == '-' || c == '_' || c == '.') {
				return false
			}
		}
		inner = inner[:i]
	}
	ip := net.ParseIP(inner)
	return ip != nil && strings.Contains(inner, ":")
}

// SaturatingAdd returns a+b clamped to the int64 range instead of
// wrapping: a body cap computed from a huge configured limit plus
// slack must stay huge (effectively unlimited), never wrap negative
// and silently drop the cap or reject everything.
func SaturatingAdd(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

// MaxBody caps the request body at limit bytes via http.MaxBytesReader.
// Apply it to every non-streaming write endpoint in the router; uploads get
// MaxUploadBytes plus multipart slack, downloads are GETs. Handlers reading
// past the cap get an error and the connection is closed by the server.
// The cap applies to chunked bodies too (MaxBytesReader counts bytes
// as they arrive, declared Content-Length or not). A negative limit
// can only be a saturated/overflowed huge value, so it is treated
// as math.MaxInt64 — effectively unlimited, but still through the
// counting reader — never as "no cap". Zero keeps the historical
// no-cap meaning for callers that pass it deliberately.
func MaxBody(limit int64) func(http.Handler) http.Handler {
	if limit < 0 {
		limit = math.MaxInt64
	}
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
