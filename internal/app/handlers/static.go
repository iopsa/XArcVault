package handlers

import (
	"encoding/json"
	"net/http"
	"path/filepath"

	"xarchive/internal/app/config"
	"xarchive/internal/app/drive"
)

// configJS mirrors GET /config.js: runtime config for the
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

// panelGate returns 403 only when the panel is restricted to domain hosts
// (admin_domain_only) and the request comes from localhost/IP. The hostCheck
// middleware already limits every request to the app domain or loopback, so
// any other host is allowed here.
func panelGate(cfg *config.Config, w http.ResponseWriter, r *http.Request) bool {
	if cfg.AdminDomainOnly() && isLocalHost(hostHeader(r)) {
		writeErr(w, http.StatusForbidden, "Access denied.")
		return false
	}
	return true
}

// PanelHTML serves the only UI page at the root (/).
func PanelHTML(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !panelGate(cfg, w, r) {
			return
		}
		http.ServeFile(w, r, filepath.Join(cfg.StaticDir(), "index.html"))
	})
}

// AppJS serves the panel script from the same static directory as the page.
func AppJS(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !panelGate(cfg, w, r) {
			return
		}
		http.ServeFile(w, r, filepath.Join(cfg.StaticDir(), "app.js"))
	})
}

// Health reports liveness plus pool state: "degraded" when no Drive account
// is connected or the archive root is not configured yet, so monitoring can
// tell a fresh install from a working pool. Always 200 while serving.
func Health(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		})
	})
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

// StaticFile serves the shared /static assets (style.css, favicon.svg).
func StaticFile(cfg *config.Config, name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(cfg.StaticDir(), name))
	})
}
