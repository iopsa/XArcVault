package handlers

import (
	"encoding/json"
	"net/http"
	"path/filepath"

	"archive-go/config"
)

// configJS mirrors GET /config.js (server.js:700-711): runtime config for the
// admin frontend, generated from env/oauth_config.json, no-store cached.
// adminUsername lets the login form prefill the current username after it is
// renamed through the settings panel.
func ConfigJS(cfg *config.Config) http.Handler {
	type cfgJS struct {
		BackendURL    string `json:"backendUrl"`
		AuthURL       string `json:"authUrl"`
		OAuthOrigin   string `json:"oauthOrigin"`
		AdminUsername string `json:"adminUsername"`
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload := cfgJS{
			BackendURL:    cfg.BackendURL(),
			AuthURL:       cfg.AuthURL(),
			OAuthOrigin:   oauthURLHost(cfg.RedirectURI()),
			AdminUsername: cfg.AdminUsername(),
		}
		data, _ := json.Marshal(payload)
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("window.ARCHIVE_CONFIG = " + string(data) + ";\n"))
	})
}

// adminGate returns 403 only when the admin panel is restricted to domain
// hosts (admin_domain_only) and the request comes from localhost/IP. The
// hostCheck middleware already limits every request to the app domain or
// loopback, so any other host is allowed here.
func adminGate(cfg *config.Config, w http.ResponseWriter, r *http.Request) bool {
	if cfg.AdminDomainOnly() && isLocalHost(hostHeader(r)) {
		writeErr(w, http.StatusForbidden, "Access denied.")
		return false
	}
	return true
}

// AdminHTML mirrors serveAdmin for /admin, /admin.html, /admin/, /.
func AdminHTML(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !adminGate(cfg, w, r) {
			return
		}
		http.ServeFile(w, r, filepath.Join(cfg.StaticAdminDir(), "admin.html"))
	})
}

// AdminJS mirrors GET /app-admin.js host-gated asset.
func AdminJS(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !adminGate(cfg, w, r) {
			return
		}
		http.ServeFile(w, r, filepath.Join(cfg.StaticAdminDir(), "app-admin.js"))
	})
}

// Health mirrors GET /api/health.
func Health() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "Google Drive Pooling API is running"})
	})
}

// NotFoundAPI mirrors app.use('/api', 404 JSON) (server.js:1439-1441).
func NotFoundAPI() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "Endpoint tidak ditemukan.")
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

// StaticFile serves the shared /static assets (style.css, favicon.svg).
func StaticFile(cfg *config.Config, name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(cfg.StaticDir(), name))
	})
}
