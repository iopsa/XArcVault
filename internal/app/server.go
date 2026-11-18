// Package app owns the XArchive server: configuration, the Drive pool, the
// full-admin HTTP panel and the small CLI helper. The root main.go is only a
// thin entry point that calls Run.
package app

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/crypto"
	"xarchive/internal/app/drive"
	"xarchive/internal/app/handlers"
	"xarchive/internal/app/middleware"
)

// Run loads configuration, initialises the storage pool and serves the panel.
// It also handles `xarchive set-password` before starting the server.
func Run() {
	cfgPath := os.Getenv("CONFIG_PATH")
	if cfgPath == "" {
		cfgPath = "oauth_config.json"
	}

	// CLI helper for fresh installs (see README): set the admin password
	// without hand-editing a bcrypt hash into oauth_config.json.
	if len(os.Args) > 1 && os.Args[1] == "set-password" {
		runSetPassword(cfgPath, os.Args[2:])
		return
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("Gagal memuat konfigurasi: %v", err)
	}

	pool := drive.NewPool(cfg)
	if err := pool.Load(context.Background()); err != nil {
		// Non-fatal: the admin can still log in and connect accounts (parity
		// with server.js, which only logs init failures).
		log.Printf("Pool init FAILED: %v", err)
	}

	server := &http.Server{
		Addr: cfg.BindAddr() + ":" + cfg.Port(),
		// Mirrors app.listen(PORT, '127.0.0.1') — admin backend is
		// loopback-only and always sits behind nginx.
		Handler: NewRouter(cfg, pool),
		// Large uploads/downloads are long-lived streams, so only the header
		// and idle phases carry timeouts (no ReadTimeout/WriteTimeout).
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       180 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	log.Printf("GDrive Pooling Admin Backend (Go) running on %s:%s (admin-only)", cfg.BindAddr(), cfg.Port())
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server berhenti: %v", err)
	}
}

// runSetPassword implements `xarchive set-password [password]` — the
// bootstrap step for fresh installs: bcrypt-hashes the password into
// oauth_config.json (atomically, every other key preserved) so the admin can
// sign in. A fresh install has no password, and login stays disabled until
// one is set.
func runSetPassword(cfgPath string, args []string) {
	password := ""
	if len(args) > 0 {
		password = args[0]
	} else {
		fmt.Fprint(os.Stderr, "New admin password (min. 8 characters): ")
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err != nil && line == "" {
			log.Fatalf("Gagal membaca password: %v", err)
		}
		password = strings.TrimRight(line, "\r\n")
	}
	if len(password) < 8 {
		log.Fatalf("Password minimal 8 karakter.")
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("Gagal memuat konfigurasi: %v", err)
	}
	s := cfg.SettingsSnapshot()
	if s.AdminPasswordHash != "" && crypto.CompareHashPassword(s.AdminPasswordHash, password) {
		fmt.Println("Password sama dengan yang tersimpan; tidak ada perubahan.")
		return
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		log.Fatalf("Gagal membuat hash password: %v", err)
	}
	s.AdminPasswordHash = hash
	if err := cfg.ApplySettings(s); err != nil {
		log.Fatalf("Gagal menulis konfigurasi: %v", err)
	}
	fmt.Printf("Password admin berhasil disimpan ke %s\n", cfg.ConfigPath())
	fmt.Println("Sekarang Anda bisa login di panel admin dengan username dan password ini.")
}

// NewRouter wires every route the same way server.js did, reusing the
// middleware chain (CORS -> security headers -> host check).
func NewRouter(cfg *config.Config, pool *drive.Pool) http.Handler {
	m := middleware.New(cfg)
	auth := middleware.RequireAuth(cfg)
	downloadAuth := middleware.RequireDownloadAuth(cfg)

	// Rate limiters (values mirror server.js:306-332).
	loginLimiter := middleware.NewLimiter(5, 15*time.Minute, "Too many login attempts. Try again in 15 minutes.", true)
	readLimiter := middleware.NewLimiter(120, time.Minute, "Too many requests. Try again shortly.", false)
	downloadLimiter := middleware.NewLimiter(60, time.Minute, "Too many download requests. Try again shortly.", false)

	mux := http.NewServeMux()

	// Shared static assets.
	mux.Handle("GET /style.css", handlers.StaticFile(cfg, "style.css"))
	mux.Handle("GET /favicon.svg", handlers.StaticFile(cfg, "favicon.svg"))

	// One full-admin panel — no separate viewer page or admin-only asset set.
	panelHTML := handlers.PanelHTML(cfg)
	mux.Handle("GET /admin", panelHTML)
	mux.Handle("GET /admin.html", panelHTML)
	mux.Handle("GET /admin/", panelHTML)
	mux.Handle("GET /{$}", panelHTML)
	mux.Handle("GET /app.js", handlers.AppJS(cfg))
	mux.Handle("GET /config.js", handlers.ConfigJS(cfg))

	// Health.
	mux.Handle("GET /api/health", handlers.Health())

	// Auth.
	mux.Handle("POST /api/auth/login", loginLimiter.Wrap(handlers.Login(cfg)))
	mux.Handle("GET /api/auth/google/login", auth(handlers.OAuthLogin(cfg, pool)))
	mux.Handle("GET /api/auth/google/callback", handlers.OAuthCallback(cfg, pool))

	// Storage pool (quota status, account removal).
	mux.Handle("GET /api/storage/status", auth(handlers.StorageStatus(cfg, pool)))
	mux.Handle("DELETE /api/storage/accounts/{email}", auth(handlers.DeleteAccount(cfg, pool)))

	// Admin settings panel (runtime configuration).
	mux.Handle("GET /api/admin/settings", auth(handlers.GetSettings(cfg)))
	mux.Handle("POST /api/admin/settings", auth(handlers.UpdateSettings(cfg, pool)))

	// Guided Google OAuth setup (wizard validation + credential storage).
	mux.Handle("POST /api/admin/oauth/validate", auth(handlers.ValidateOAuth(cfg)))
	mux.Handle("POST /api/admin/oauth/credentials", auth(handlers.UpdateOAuthCredentials(cfg)))

	// Files & folders.
	mux.Handle("GET /api/files", readLimiter.Wrap(auth(handlers.ListFiles(cfg, pool))))
	mux.Handle("POST /api/folder", auth(handlers.CreateFolder(cfg, pool)))
	mux.Handle("PATCH /api/files/{file_id}", auth(handlers.RenameMoveFile(cfg, pool)))
	mux.Handle("DELETE /api/files/{file_id}", auth(handlers.DeleteFile(cfg, pool)))

	// Downloads (ticket + streaming proxy with ranges).
	mux.Handle("POST /api/download/{file_id}/ticket", auth(handlers.DownloadTicket(cfg)))
	mux.Handle("GET /api/download/{file_id}", downloadLimiter.Wrap(downloadAuth(handlers.Download(cfg, pool))))

	// Uploads.
	mux.Handle("POST /api/upload", auth(handlers.Upload(cfg, pool)))

	// Unknown API paths answer JSON (server.js:1439-1441); everything else
	// keeps the Express-style 404 page.
	mux.Handle("/api", handlers.NotFoundAPI())
	mux.Handle("/api/", handlers.NotFoundAPI())

	// Any unmatched non-API path gets the Express default 404 page
	// ("Cannot GET /path"); the admin home pattern /{$} stays more specific.
	mux.Handle("/", handlers.NotFoundExpress())

	return m.Wrap(mux)
}
