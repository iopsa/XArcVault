package handlers

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/drive"
	"xarcvault/internal/app/middleware"
)

// ConfigJS serves GET /config.js: runtime config for the admin frontend,
// generated from env/oauth_config.json, no-store cached. It deliberately
// does NOT include the admin username: this file is unauthenticated, and
// disclosing the (possibly renamed) username would hand credential
// guessers half of the login. The login form defaults to "admin" and the
// operator types a renamed username themselves.
func ConfigJS(cfg *config.Config) http.Handler {
	type cfgJS struct {
		BackendURL  string `json:"backendUrl"`
		AuthURL     string `json:"authUrl"`
		OAuthOrigin string `json:"oauthOrigin"`
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload := cfgJS{
			BackendURL:  trustedOriginURL(cfg.BackendURL()),
			AuthURL:     trustedOriginURL(cfg.AuthURL()),
			OAuthOrigin: trustedOAuthOrigin(cfg.RedirectURI()),
		}
		data, _ := json.Marshal(payload)
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("window.ARCHIVE_CONFIG = " + string(data) + ";\n"))
	})
}

// trustedOriginURL blanks a placeholder BACKEND_URL/AUTH_URL
// naming a reserved example domain (copied verbatim from
// documentation): the frontend must fall back to its own origin
// instead of calling example.com, matching the middleware's
// refusal to trust such an origin for CORS/CSP.
// trustedOAuthOrigin is trustedOriginURL for the redirect URI's
// origin: a reserved-example placeholder redirect must not join
// the frontend postMessage allowlist.
func trustedOAuthOrigin(raw string) string {
	origin := oauthURLHost(raw)
	if origin == "" {
		return ""
	}
	u, err := url.Parse(origin)
	if err != nil || config.IsReservedExampleHost(u.Hostname()) {
		return ""
	}
	return origin
}

func trustedOriginURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || config.IsReservedExampleHost(u.Hostname()) {
		return ""
	}
	return raw
}

// panelGate returns 403 only when the panel is restricted to domain hosts
// (admin_domain_only) and the request comes from loopback (localhost,
// 127.0.0.1 or [::1]). The hostCheck middleware already limits every
// request to the app domain or loopback, so any other host is allowed here.
func panelGate(cfg *config.Config, w http.ResponseWriter, r *http.Request) bool {
	if cfg.AdminDomainOnly() && middleware.IsLoopbackHost(hostHeader(r)) {
		writeErr(w, http.StatusForbidden, "Access denied.")
		return false
	}
	return true
}

// gzipCache holds precompressed static assets keyed by
// path+size+mtime: app.js is ~229KB raw, ~62KB gzipped, and the
// origin served it uncompressed (Cloudflare may compress at the
// edge, direct/LAN access paid full size on every cold load).
var gzipCache sync.Map // string -> []byte

func gzippedStatic(path string, info os.FileInfo) ([]byte, bool) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".js", ".css", ".html", ".svg":
	default:
		return nil, false
	}
	key := fmt.Sprintf("%s|%d|%d", path, info.Size(), info.ModTime().UnixNano())
	if hit, ok := gzipCache.Load(key); ok {
		return hit.([]byte), true
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, false
	}
	if _, err := zw.Write(data); err != nil {
		return nil, false
	}
	if err := zw.Close(); err != nil {
		return nil, false
	}
	if buf.Len() >= len(data) {
		return nil, false
	}
	gzipCache.Store(key, buf.Bytes())
	return buf.Bytes(), true
}

// acceptsGzip parses Accept-Encoding properly: coding tokens are
// case-insensitive, q-values decide acceptability (q=0, q=0.0 and
// q=0.000 all refuse; the old substring check also refused
// q=0.5), "*" matches gzip only when no explicit gzip/x-gzip
// token is present (an explicit "gzip;q=0" beats "*;q=1"), and
// repeated headers are combined. A token with an unparseable or
// out-of-range q is treated as refused — never guess an encoding
// the client may not decode.
func acceptsGzip(r *http.Request) bool {
	var explicit, wildcard *float64
	for _, header := range r.Header.Values("Accept-Encoding") {
		for _, part := range strings.Split(header, ",") {
			fields := strings.Split(part, ";")
			token := strings.ToLower(strings.TrimSpace(fields[0]))
			if token != "gzip" && token != "x-gzip" && token != "*" {
				continue
			}
			q := 1.0
			valid := true
			for _, param := range fields[1:] {
				name, value, found := strings.Cut(strings.TrimSpace(param), "=")
				if !found || !strings.EqualFold(strings.TrimSpace(name), "q") {
					continue
				}
				parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				if err != nil || parsed < 0 || parsed > 1 {
					valid = false
					break
				}
				q = parsed
			}
			if !valid {
				q = 0
			}
			if token == "*" {
				if wildcard == nil {
					wildcard = &q
				}
			} else if explicit == nil {
				explicit = &q
			}
		}
	}
	if explicit != nil {
		return *explicit > 0
	}
	return wildcard != nil && *wildcard > 0
}

// assetCacheControl is the Cache-Control for app.js/style.css/
// theme-init.js: a numeric ?v= cache-buster (the form index.html
// emits, bumped on every deploy that changes the asset) makes the
// URL content-addressed in practice, so it may be cached
// immutably for a year and repeat panel loads skip even the ETag
// revalidation. Private, not public: the v value is
// client-chosen, and a shared cache must not let a pre-requested
// future ?v= pin today's bytes under tomorrow's version URL for
// everyone. Unversioned or non-numeric-v requests keep the short
// revalidating lifetime.
func assetCacheControl(r *http.Request) string {
	v := r.URL.Query().Get("v")
	if v != "" && len(v) <= 10 {
		numeric := true
		for i := 0; i < len(v); i++ {
			if v[i] < '0' || v[i] > '9' {
				numeric = false
				break
			}
		}
		if numeric {
			return "private, max-age=31536000, immutable"
		}
	}
	return "public, max-age=3600, must-revalidate"
}

// serveStaticFile serves one file from the static directory with an ETag
// and the given Cache-Control, honouring If-None-Match / If-Modified-Since
// (via http.ServeContent) so repeat panel loads revalidate cheaply instead
// of re-downloading app.js/style.css — or, worse, running a stale cached
// script against a newer API. Text assets are gzip-encoded when the
// client accepts it (Range requests keep the plain ServeContent path).
func serveStaticFile(w http.ResponseWriter, r *http.Request, path, cacheControl string) {
	f, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	gzipped := false
	var gzData []byte
	if r.Header.Get("Range") == "" && acceptsGzip(r) {
		gzData, gzipped = gzippedStatic(path, info)
	}
	etag := fmt.Sprintf("\"%x-%x\"", info.Size(), info.ModTime().UnixNano())
	if gzipped {
		etag = fmt.Sprintf("\"%x-%x-gzip\"", info.Size(), info.ModTime().UnixNano())
	}
	h := w.Header()
	h.Set("ETag", etag)
	h.Set("Cache-Control", cacheControl)
	h.Add("Vary", "Accept-Encoding")
	if match := r.Header.Get("If-None-Match"); match != "" {
		for _, candidate := range strings.Split(match, ",") {
			candidate = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(candidate), "W/"))
			if candidate == etag || candidate == "*" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}
	// Static assets are small panel files, never long streams, so a
	// write deadline is safe here (unlike downloads) and stops a
	// stalled client pinning the connection forever.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(60 * time.Second))
	if gzipped {
		h.Set("Content-Encoding", "gzip")
		h.Set("Content-Length", strconv.Itoa(len(gzData)))
		// Content-Type from extension, matching ServeContent.
		switch strings.ToLower(filepath.Ext(path)) {
		case ".js":
			h.Set("Content-Type", "text/javascript; charset=utf-8")
		case ".css":
			h.Set("Content-Type", "text/css; charset=utf-8")
		case ".html":
			h.Set("Content-Type", "text/html; charset=utf-8")
		case ".svg":
			h.Set("Content-Type", "image/svg+xml")
		}
		if r.Method != http.MethodHead {
			_, _ = w.Write(gzData)
		}
		return
	}
	// ServeContent sets Content-Type from the extension, handles
	// If-Modified-Since and range requests, and streams the file.
	http.ServeContent(w, r, filepath.Base(path), info.ModTime(), f)
}

// PanelHTML serves the only UI page at the root (/). The HTML shell is
// revalidated on every load (no-cache) so a deployed update — which bumps
// the ?v= asset URLs — takes effect immediately.
func PanelHTML(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !panelGate(cfg, w, r) {
			return
		}
		serveStaticFile(w, r, filepath.Join(cfg.StaticDir(), "index.html"), "no-cache")
	})
}

// AppJS serves the panel script from the same static directory as the page.
// It is referenced with a ?v= cache-buster: versioned URLs are
// immutable-cached, unversioned ones revalidate (assetCacheControl).
func AppJS(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !panelGate(cfg, w, r) {
			return
		}
		serveStaticFile(w, r, filepath.Join(cfg.StaticDir(), "app.js"),
			assetCacheControl(r))
	})
}

// Health reports liveness. Unauthenticated callers (Docker healthcheck,
// uptime monitors) learn only that the process is serving — account
// counts, reconnect state and root configuration are operational detail
// disclosed solely to a request carrying a valid admin session. Always
// 200 while serving so healthchecks do not flap on a degraded pool.
func Health(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Detail (account counts, RAM) is admin-only AND withheld
		// while the forced default-password change is pending: a
		// ChangeMe session gets the same minimal body as an
		// unauthenticated caller.
		if !middleware.IsAdminRequest(cfg, r) {
			writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok"})
			return
		}
		if mustChangeEffective(cfg) {
			// Minimal detail under the forced change, but journal
			// state is actionable (restart is the exit) and carries
			// no identifier, so an authenticated session sees it.
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":          "ok",
				"journal_pending": cfg.JournalPending(),
			})
			return
		}
		accounts := pool.Size()
		needingReconnect := pool.AccountsNeedingReconnect()
		rootConfigured := cfg.RootFolderID() != "" && cfg.RootFolderID() != rootPlaceholder
		status := "ok"
		if accounts == 0 || !rootConfigured || needingReconnect > 0 {
			status = "degraded"
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":                     status,
			"accounts":                   accounts,
			"accounts_needing_reconnect": needingReconnect,
			"root_configured":            rootConfigured,
			"memory_bytes":               processRSSBytes(),
			"journal_pending":            cfg.JournalPending(),
			"journal_cleanup_pending":    cfg.JournalCleanupPending(),
		})
	})
}

// processRSSBytes reports the process resident set size — the RAM
// the panel actually occupies on the server, shown in the dashboard
// corner pill. Linux reads /proc/self/statm; elsewhere it falls back
// to the Go runtime's total obtained memory.
func processRSSBytes() int64 {
	if data, err := os.ReadFile("/proc/self/statm"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 2 {
			if pages, err := strconv.ParseInt(fields[1], 10, 64); err == nil && pages > 0 {
				return pages * int64(os.Getpagesize())
			}
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return int64(ms.Sys)
}

// NotFoundAPI mirrors app.use('/api', 404 JSON).
func NotFoundAPI() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "Endpoint not found.")
	})
}

// NotFoundExpress mimics the Express default 404 page for non-API paths
// ("Cannot GET /foo", text/html).
func NotFoundExpress() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("Cannot " + escapeHTML(r.Method) + " " + escapeHTML(safePath(r)) + ""))
	})
}

// safePath returns a plain renderable path for the Express-style 404.
func safePath(r *http.Request) string {
	p := r.URL.Path
	if p == "" {
		p = "/"
	}
	return p
}

// StaticFile serves the shared static assets (style.css, favicon.svg,
// theme-init.js, fonts) with ETag revalidation; style.css and
// theme-init.js are referenced with a ?v= cache-buster and get
// immutable caching when versioned (assetCacheControl). The HTML
// shell (PanelHTML) stays no-cache so a version bump is picked up.
func StaticFile(cfg *config.Config, name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveStaticFile(w, r, filepath.Join(cfg.StaticDir(), name),
			assetCacheControl(r))
	})
}
