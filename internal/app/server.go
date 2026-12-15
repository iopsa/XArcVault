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
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/crypto"
	"xarchive/internal/app/drive"
	"xarchive/internal/app/handlers"
	"xarchive/internal/app/middleware"
)

// Version is stamped by release builds via -ldflags -X.
var Version = "dev"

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
		log.Fatalf("Failed to load configuration: %v", err)
	}

	cleanupStaleUploadTemps(cfg.UploadTmpDir(), 24*time.Hour)

	pool := drive.NewPool(cfg)
	if err := pool.Load(context.Background()); err != nil {
		// Non-fatal: the admin can still log in and connect accounts (parity
		// with the original Node version, which only logs init failures).
		log.Printf("Pool init FAILED: %v", err)
	}

	server := &http.Server{
		Addr: cfg.BindAddr() + ":" + cfg.Port(),
		// Mirrors app.listen(PORT, '127.0.0.1') — admin backend is
		// loopback-only and always sits behind nginx.
		Handler: NewRouter(cfg, pool),
		// Large uploads/downloads are long-lived streams, so there is no
		// whole-request ReadTimeout/WriteTimeout: either would kill a
		// multi-GB transfer mid-stream. Slow-loris exposure is bounded by
		// the header timeout + small header cap, per-route MaxBytesReader
		// body caps, rate limiters and the upload concurrency semaphore.
		// Handlers that stream should set per-write deadlines with
		// http.ResponseController instead of a global WriteTimeout.
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	// Graceful shutdown: SIGINT/SIGTERM stop accepting new requests and let
	// in-flight uploads/downloads finish within the grace window.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		log.Printf("Shutdown signal received, draining connections...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("Graceful shutdown timed out: %v", err)
		}
	}()

	log.Printf("GDrive Pooling Admin Backend (Go) %s running on %s:%s (admin-only)", Version, cfg.BindAddr(), cfg.Port())
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server stopped: %v", err)
	}
	log.Printf("Server stopped cleanly.")
}

// cleanupStaleUploadTemps removes orphaned upload staging files older than
// maxAge (left behind by a crash or kill mid-upload).
func cleanupStaleUploadTemps(dir string, maxAge time.Duration) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-maxAge)
	removed := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "upload_") {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err == nil {
			removed++
		}
	}
	if removed > 0 {
		log.Printf("Removed %d stale upload temp file(s) from %s", removed, dir)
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
			log.Fatalf("Failed to read the password: %v", err)
		}
		password = strings.TrimRight(line, "\r\n")
	}
	if len(password) < 8 {
		log.Fatalf("Password must be at least 8 characters.")
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}
	s := cfg.SettingsSnapshot()
	if s.AdminPasswordHash != "" && crypto.CompareHashPassword(s.AdminPasswordHash, password) {
		fmt.Println("Password is unchanged; nothing to do.")
		return
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		log.Fatalf("Failed to hash the password: %v", err)
	}
	s.AdminPasswordHash = hash
	if err := cfg.ApplySettings(s); err != nil {
		log.Fatalf("Failed to write the configuration: %v", err)
	}
	fmt.Printf("Admin password saved to %s\n", cfg.ConfigPath())
	fmt.Println("You can now sign in to the admin panel with this username and password.")
}

// NewRouter wires every route behind the middleware chain
// (strip untrusted forwarded headers -> exact-origin CORS -> security
// headers -> host check).
//
// Rate limiting: authenticated routes place their limiter AFTER auth, so
// unauthenticated noise gets 401 without burning the admin's budget.
// Buckets: login (failures only), read, general write, download, health,
// OAuth callback, and strict buckets for TOTP proof attempts, backup
// export/import, OAuth credential validation/storage, and settings
// changes / session revocation. Uploads additionally pass a concurrency
// semaphore. Every write route caps its body with MaxBytesReader
// (middleware.MaxBody); uploads get MaxUploadBytes plus multipart slack.
func NewRouter(cfg *config.Config, pool *drive.Pool) http.Handler {
	m := middleware.New(cfg)
	auth := middleware.RequireAuth(cfg)
	downloadAuth := middleware.RequireDownloadAuth(cfg)

	loginLimiter := middleware.NewLimiter(5, 15*time.Minute, "Too many login attempts. Try again in 15 minutes.", true)
	readLimiter := middleware.NewLimiter(120, time.Minute, "Too many requests. Try again shortly.", false)
	writeLimiter := middleware.NewLimiter(240, time.Minute, "Too many requests. Try again shortly.", false)
	downloadLimiter := middleware.NewLimiter(60, time.Minute, "Too many download requests. Try again shortly.", false)
	healthLimiter := middleware.NewLimiter(60, time.Minute, "Too many requests. Try again shortly.", false)
	callbackLimiter := middleware.NewLimiter(30, 15*time.Minute, "Too many requests. Try again shortly.", false)
	// Strict buckets for sensitive operations. TOTP counts failures only
	// (proof guessing), the rest count every call.
	totpLimiter := middleware.NewLimiter(10, 15*time.Minute, "Too many two-factor attempts. Try again in 15 minutes.", true)
	backupLimiter := middleware.NewLimiter(10, time.Hour, "Too many backup operations. Try again later.", false)
	oauthLimiter := middleware.NewLimiter(20, 15*time.Minute, "Too many OAuth credential attempts. Try again shortly.", false)
	settingsLimiter := middleware.NewLimiter(30, 15*time.Minute, "Too many settings changes. Try again shortly.", false)
	uploadSlots := middleware.NewSemaphore(3, "Too many uploads in progress. Wait for one to finish.")

	// Body caps. JSON/form endpoints are small; backup import carries the
	// whole config + token store (handler caps at 5 MiB); uploads stream
	// to disk under MaxUploadBytes.
	smallBody := middleware.MaxBody(1 << 20)
	backupBody := middleware.MaxBody(6 << 20)
	uploadCap := cfg.MaxUploadBytes()
	if uploadCap <= 0 {
		uploadCap = 16 << 30
	}
	uploadBody := middleware.MaxBody(uploadCap + (1 << 20))

	mux := http.NewServeMux()

	// Shared static assets.
	mux.Handle("GET /style.css", handlers.StaticFile(cfg, "style.css"))
	mux.Handle("GET /favicon.svg", handlers.StaticFile(cfg, "favicon.svg"))

	// One full-admin panel at the root — no viewer page, no /admin path.
	mux.Handle("GET /{$}", handlers.PanelHTML(cfg))
	mux.Handle("GET /app.js", handlers.AppJS(cfg))
	mux.Handle("GET /config.js", handlers.ConfigJS(cfg))

	// Health (minimal unauthenticated body; detail only for the admin).
	mux.Handle("GET /api/health", healthLimiter.Wrap(handlers.Health(cfg, pool)))

	// Auth. Login is limited before auth (there is no session yet);
	// logout only clears a cookie but still gets the write budget.
	mux.Handle("POST /api/auth/login", loginLimiter.Wrap(smallBody(handlers.Login(cfg))))
	mux.Handle("POST /api/auth/logout", writeLimiter.Wrap(smallBody(handlers.Logout(cfg))))
	mux.Handle("POST /api/auth/revoke-sessions", auth(settingsLimiter.Wrap(smallBody(handlers.RevokeSessions(cfg)))))
	mux.Handle("GET /api/auth/me", auth(readLimiter.Wrap(handlers.Me(cfg))))
	mux.Handle("GET /api/auth/google/login", auth(writeLimiter.Wrap(handlers.OAuthLogin(cfg, pool))))
	mux.Handle("GET /api/auth/google/callback", callbackLimiter.Wrap(handlers.OAuthCallback(cfg, pool)))

	// Storage pool (quota status, account removal).
	mux.Handle("GET /api/storage/status", auth(readLimiter.Wrap(handlers.StorageStatus(cfg, pool))))
	mux.Handle("DELETE /api/storage/accounts/{email}", auth(writeLimiter.Wrap(handlers.DeleteAccount(cfg, pool))))

	// Admin settings panel (runtime configuration).
	mux.Handle("GET /api/admin/settings", auth(readLimiter.Wrap(handlers.GetSettings(cfg))))
	mux.Handle("POST /api/admin/settings", auth(settingsLimiter.Wrap(smallBody(handlers.UpdateSettings(cfg, pool)))))

	// Guided Google OAuth setup (wizard validation + credential storage).
	mux.Handle("POST /api/admin/oauth/validate", auth(oauthLimiter.Wrap(smallBody(handlers.ValidateOAuth(cfg)))))
	mux.Handle("POST /api/admin/oauth/credentials", auth(oauthLimiter.Wrap(smallBody(handlers.UpdateOAuthCredentials(cfg)))))

	// Two-factor authentication (TOTP) and backup export/import.
	mux.Handle("POST /api/admin/totp/setup", auth(totpLimiter.Wrap(smallBody(handlers.TOTPSetup(cfg)))))
	mux.Handle("POST /api/admin/totp/enable", auth(totpLimiter.Wrap(smallBody(handlers.TOTPEnable(cfg)))))
	mux.Handle("POST /api/admin/totp/disable", auth(totpLimiter.Wrap(smallBody(handlers.TOTPDisable(cfg)))))
	mux.Handle("GET /api/admin/backup", auth(backupLimiter.Wrap(handlers.ExportBackup(cfg))))
	mux.Handle("POST /api/admin/backup", auth(backupLimiter.Wrap(backupBody(handlers.ImportBackup(cfg, pool)))))

	// Files & folders.
	mux.Handle("GET /api/files", auth(readLimiter.Wrap(handlers.ListFiles(cfg, pool))))
	mux.Handle("POST /api/folder", auth(writeLimiter.Wrap(smallBody(handlers.CreateFolder(cfg, pool)))))
	mux.Handle("PATCH /api/files/{file_id}", auth(writeLimiter.Wrap(smallBody(handlers.RenameMoveFile(cfg, pool)))))
	mux.Handle("DELETE /api/files/{file_id}", auth(writeLimiter.Wrap(handlers.DeleteFile(cfg, pool))))
	mux.Handle("POST /api/files/{file_id}/restore", auth(writeLimiter.Wrap(smallBody(handlers.RestoreFile(cfg, pool)))))
	mux.Handle("GET /api/admin/audit", auth(readLimiter.Wrap(handlers.AuditTrail(cfg))))

	// Downloads (ticket + streaming proxy with ranges). The download
	// limiter sits after ticket/session auth.
	mux.Handle("POST /api/download/{file_id}/ticket", auth(writeLimiter.Wrap(smallBody(handlers.DownloadTicket(cfg)))))
	mux.Handle("GET /api/download/{file_id}", downloadAuth(downloadLimiter.Wrap(handlers.Download(cfg, pool))))

	// Uploads: auth first, then the concurrency semaphore, then the
	// body cap around the streaming handler.
	mux.Handle("POST /api/upload", auth(uploadSlots.Wrap(uploadBody(handlers.Upload(cfg, pool)))))

	// Unknown API paths answer JSON; everything else
	// keeps the Express-style 404 page.
	mux.Handle("/api", handlers.NotFoundAPI())
	mux.Handle("/api/", handlers.NotFoundAPI())

	// Any unmatched non-API path gets the Express default 404 page
	// ("Cannot GET /path"); the root panel pattern /{$} stays more specific.
	mux.Handle("/", handlers.NotFoundExpress())

	return m.Wrap(mux)
}
