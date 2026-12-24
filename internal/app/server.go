// Package app owns the DriveStash server: configuration, the Drive pool, the
// full-admin HTTP panel and the small CLI helper. The root main.go is only a
// thin entry point that calls Run.
package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
	"drivestash/internal/app/handlers"
	"drivestash/internal/app/logsafe"
	"drivestash/internal/app/middleware"
)

// Version is stamped by release builds via -ldflags -X.
var Version = "dev"

// startupErr renders a startup/CLI error for the log
// (round 40 low): config, journal and lock errors embed
// filesystem paths (and occasionally emails/URLs) in
// their operator guidance, and the old %v Fatalf surface
// printed them raw into the journal. SafeText keeps the
// guidance, refs the sensitive substrings.
func startupErr(err error) string {
	if err == nil {
		return "-"
	}
	return logsafe.SafeText(err.Error())
}

// configPathFromEnv resolves CONFIG_PATH like the other path envs
// (BASE_DIR/CREDENTIALS_DIR/UPLOAD_TMP_DIR in config): surrounding
// whitespace and U+FEFF are trimmed (config.TrimIdentifier) and a
// whitespace/FEFF-only value counts as unset, falling back to
// ./oauth_config.json — a stray BOM must not silently mint a fresh
// config in a file literally named U+FEFF, orphaning the real one.
func configPathFromEnv() string {
	if cfgPath := config.TrimIdentifier(os.Getenv("CONFIG_PATH")); cfgPath != "" {
		return cfgPath
	}
	return "oauth_config.json"
}

// usageText is the top-level CLI usage, printed for --help/-h (stdout,
// exit 0) and after an unknown-argument error (stderr, exit 2).
const usageText = `Usage: drivestash [command]

With no arguments, runs the server.

Commands:
  set-password [--clear-totp] [--clear-client-secret] [--] [password]
                Set the admin password, revoke all sessions, and
                optionally clear TOTP / the stored OAuth client secret.
  --help, -h    Show this usage and exit.
  --version     Print the version and exit.
`

// cliAction is the top-level command parseCLI resolved.
type cliAction int

const (
	cliServe cliAction = iota
	cliSetPassword
	cliHelp
	cliVersion
)

// parseCLI resolves the top-level arguments (os.Args[1:]): no
// arguments serves, set-password runs the password helper with the
// remaining arguments, and --help/-h/--version stand alone. Anything
// else — a typo'd subcommand, an unknown flag, extra arguments after
// --help/--version — is a usage error, never a silent server start:
// `drivestash set-passwrod` must not boot the panel (and take the
// instance lock) while the operator thinks a password was set.
func parseCLI(args []string) (cliAction, []string, error) {
	if len(args) == 0 {
		return cliServe, nil, nil
	}
	// Round 42 low: unknown arguments are never echoed
	// to stderr -- an operator who pasted a password (or
	// a token) as the first argument would otherwise
	// find it in the terminal scrollback / journal,
	// the same rule parseSetPasswordArgs already
	// follows for unknown flags. The usage text below
	// the error shows the valid shapes.
	switch args[0] {
	case "set-password":
		return cliSetPassword, args[1:], nil
	case "--help", "-h":
		if len(args) > 1 {
			return cliServe, nil, fmt.Errorf("unexpected argument after %s (not echoed; it may be a mistyped password)", args[0])
		}
		return cliHelp, nil, nil
	case "--version":
		if len(args) > 1 {
			return cliServe, nil, errors.New("unexpected argument after --version (not echoed; it may be a mistyped password)")
		}
		return cliVersion, nil, nil
	default:
		return cliServe, nil, errors.New("unknown argument (not echoed; it may be a mistyped password)")
	}
}

// Run loads configuration, initialises the storage pool and serves the panel.
// It also handles `drivestash set-password` before starting the server.
func Run() {
	action, rest, err := parseCLI(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "drivestash: %v\n\n%s", err, usageText)
		os.Exit(2)
	}
	switch action {
	case cliHelp:
		fmt.Print(usageText)
		return
	case cliVersion:
		fmt.Printf("drivestash %s\n", Version)
		return
	case cliSetPassword:
		// CLI helper for fresh installs (see README): set the admin
		// password without hand-editing a bcrypt hash into
		// oauth_config.json.
		runSetPassword(configPathFromEnv(), rest)
		return
	}
	cfgPath := configPathFromEnv()

	// Advisory instance lock for the server's whole lifetime:
	// set-password (and a second server) on the same config fails
	// with "stop the server first" instead of interleaving config
	// writes with this process. Released on exit, including crashes
	// (flock), so it never goes stale.
	//
	// Read-only deployment: an EXISTING lock file on a read-only
	// filesystem is opened read-only and flocked for real (Unix).
	// Only when the lock FILE cannot be created at all (absent lock
	// in a read-only config directory) and the configuration loads and
	// is complete (keys + admin password present, nothing to mint),
	// the server warns and continues without the lock instead of
	// refusing to start — see the README. A held lock
	// (ErrInstanceLocked) is always fatal, and an incomplete config
	// in a read-only directory is fatal too (first-run setup needs
	// writes). Without the lock, running set-password or a second
	// server concurrently is on the operator.
	instanceLock, lockErr := config.AcquireInstanceLock(cfgPath)
	if lockErr != nil && !errors.Is(lockErr, config.ErrInstanceLockUnavailable) {
		log.Fatalf("Failed to acquire the instance lock: %s", startupErr(lockErr))
	}
	defer instanceLock.Release()

	cfg, err := config.Load(cfgPath)
	if err != nil {
		if lockErr != nil {
			log.Fatalf("Failed to load configuration: %s (instance lock also unavailable: %s)", startupErr(err), startupErr(lockErr))
		}
		log.Fatalf("Failed to load configuration: %s", startupErr(err))
	}
	if lockErr != nil {
		if !cfg.CompleteForReadOnly() {
			log.Fatalf("Instance lock unavailable (%s) and the configuration is incomplete (missing keys or admin password); make the config directory writable for first-run setup", startupErr(lockErr))
		}
		log.Printf("WARNING: %s; continuing WITHOUT the instance lock because the configuration is complete. Do not run set-password or a second server against this config while this process runs.", drive.ErrStatusForLog(lockErr))
	}

	// Shared-credentials guard: a second server with a different
	// config but the same credentials directory must not interleave
	// token/service-account writes with this one. Same read-only
	// warn-continue rule as the config lock.
	//
	// Collision case: a config named ".drivestash" inside the
	// credentials directory has the SAME lock file for both
	// guards; acquiring it twice would self-contend (flock
	// conflicts within one process) and refuse to start. The
	// instance lock already held is that file, so it alone
	// provides both exclusions and the credentials lock is
	// skipped. (When the instance lock is unavailable read-only,
	// the credentials lock is still attempted and classifies the
	// same way, preserving both warnings.)
	var credLock *config.InstanceLock
	var credErr error
	locksCollide := false
	if instanceLock != nil {
		var collideErr error
		locksCollide, collideErr = config.InstanceAndCredentialsLocksCollide(cfgPath, cfg.CredentialsDir())
		if collideErr != nil {
			log.Fatalf("Failed to check the credentials lock path: %s", startupErr(collideErr))
		}
	}
	if locksCollide {
		log.Printf("Config file is named .drivestash inside the credentials directory, so the instance lock and credentials lock are the same file; holding it once for both.")
	} else {
		credLock, credErr = config.AcquireCredentialsLock(cfg.CredentialsDir())
	}
	if credErr != nil && !errors.Is(credErr, config.ErrInstanceLockUnavailable) {
		log.Fatalf("Failed to acquire the credentials lock: %s", startupErr(credErr))
	}
	defer credLock.Release()
	if credErr != nil {
		if !cfg.CompleteForReadOnly() {
			log.Fatalf("Credentials lock unavailable (%s) and the configuration is incomplete; make the credentials directory writable for first-run setup", startupErr(credErr))
		}
		log.Printf("WARNING: %s; continuing WITHOUT the credentials lock. Do not run a second server sharing this credentials directory.", drive.ErrStatusForLog(credErr))
	}

	// Ensure the staging dir exists with 0700 at startup
	// (round 34): production points UPLOAD_TMP_DIR at a
	// disk-backed dir under the app home, which may not
	// exist on first deploy. MkdirAll is a no-op for an
	// existing dir (never chmods a shared /tmp); failure is
	// a warning here -- the upload handler re-checks and
	// answers 500 -- so a read-only staging config does not
	// block panel login/recovery.
	if err := os.MkdirAll(cfg.UploadTmpDir(), 0o700); err != nil {
		log.Printf("WARNING: upload staging dir %s unavailable: %s", drive.LogRef(cfg.UploadTmpDir()), drive.ErrStatusForLog(err))
	}
	cleanupStaleUploadTemps(cfg.UploadTmpDir(), 24*time.Hour)
	// With the instance lock held, no other drivestash process can be
	// mid-write, so any atomic-write temp left in the config /
	// credentials dirs is crash debris holding secrets — remove it
	// regardless of age.
	cleanupStaleSecretTemps(cfg.ConfigPath(), cfg.CredentialsDir())

	pool := drive.NewPool(cfg)
	if err := pool.Load(context.Background()); err != nil {
		// Non-fatal: the admin can still log in and connect accounts (parity
		// with the original Node version, which only logs init failures).
		log.Printf("Pool init FAILED: %s", drive.ErrStatusForLog(err))
	}

	server := &http.Server{
		Addr: net.JoinHostPort(cfg.BindAddr(), cfg.Port()),
		// BIND_ADDR decides the listen address: loopback
		// by default (same-host reverse proxy), 0.0.0.0 in
		// production, where the panel domain is reached
		// through Cloudflare on a non-loopback address.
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
	// in-flight uploads/downloads finish within the grace window. Serve
	// runs in a goroutine and Shutdown runs in the main flow: the previous
	// arrangement (Shutdown in a goroutine, ListenAndServe in main) exited
	// the process the moment the listener closed, cutting in-flight
	// transfers instead of draining them.
	// ONE signal channel counts both signals: the first cancels
	// ctx (graceful drain), the second force-exits. The previous
	// NotifyContext + separate sigCh pair raced: os/signal fans
	// out to each registered channel in turn, so the watcher
	// could wake on ctx.Done before the first signal reached
	// sigCh, drain nothing, and then consume that first signal
	// as the "second" — force-exiting mid-drain on a single
	// SIGTERM. Counting from one channel makes the interleaving
	// impossible. Buffer 2 holds a fast double Ctrl+C even if
	// the goroutine has not run yet. serveDone disarms the
	// force-exit once the drain finished cleanly, so a signal
	// landing in the exit path cannot flip a clean stop to 1.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	var serveDone atomic.Bool
	go watchSignals(sigCh, cancel, &serveDone, func() {
		log.Printf("Second shutdown signal received, exiting immediately.")
		os.Exit(1)
	})

	// Periodic stale staging-temp cleanup (round 33 low):
	// startup-only cleanup left crash/panic orphans on disk
	// for the whole process lifetime. Hourly, same 24h age
	// bound, skipping temps an in-flight upload owns.
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cleanupStaleUploadTemps(cfg.UploadTmpDir(), 24*time.Hour)
			}
		}
	}()

	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		log.Fatalf("Failed to listen on %s: %s", server.Addr, startupErr(err))
	}
	log.Printf("DriveStash (Go) %s running on %s (admin-only)", Version, net.JoinHostPort(cfg.BindAddr(), cfg.Port()))
	err = serveGracefully(server, listener, ctx, 30*time.Second)
	serveDone.Store(true)
	if err != nil {
		log.Fatalf("Server stopped: %s", startupErr(err))
	}
	log.Printf("Server stopped cleanly.")
}

// watchSignals counts shutdown signals from the single
// registered channel: the first cancels ctx (starting the
// graceful drain), the second calls forceExit unless done is
// set (clean drain finished; a late signal must not flip the
// exit code). One channel, counted in order — no fan-out race
// between a NotifyContext and a second channel.
func watchSignals(sigCh <-chan os.Signal, cancel context.CancelFunc, done *atomic.Bool, forceExit func()) {
	<-sigCh
	cancel()
	<-sigCh
	if !done.Load() {
		forceExit()
	}
}

// serveGracefully serves until ctx is cancelled (shutdown signal) or
// Serve fails on its own. On cancellation it stops accepting new
// connections and waits up to grace for in-flight requests to finish
// before returning; a drain timeout force-closes what is left.
func serveGracefully(server *http.Server, listener net.Listener, ctx context.Context, grace time.Duration) error {
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()

	select {
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}

	log.Printf("Shutdown signal received, draining connections...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		// Drain did not finish: force-close and report failure so
		// the process exits nonzero instead of claiming a clean
		// stop after cutting in-flight requests.
		_ = server.Close()
		<-serveErr
		return fmt.Errorf("graceful shutdown timed out after %s, connections force-closed: %w", grace, err)
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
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
		// os.CreateTemp(dir, "upload_*") appends a numeric suffix;
		// only that exact shape is ours to delete from a possibly
		// shared temp directory.
		if e.IsDir() || !isUploadTempName(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || info.ModTime().After(cutoff) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if handlers.UploadTempActive(path) {
			continue // in-flight upload owns it (round 33 low)
		}
		// TOCTOU guard (round 34 low): re-stat immediately
		// before removing and require the SAME file (a
		// same-named temp created by a new upload, or a
		// swapped symlink, since the listing must not be
		// deleted), still stale, still not active.
		again, err := os.Lstat(path)
		if err != nil || !again.Mode().IsRegular() ||
			!os.SameFile(info, again) || again.ModTime().After(cutoff) ||
			handlers.UploadTempActive(path) {
			continue
		}
		if err := os.Remove(path); err == nil {
			removed++
		}
	}
	if removed > 0 {
		log.Printf("Removed %d stale upload temp file(s) from %s", removed, logsafe.LogRef(dir))
	}
}

// isUploadTempName reports whether name matches the staging temp
// shape os.CreateTemp creates for the "upload_*" pattern.
func isUploadTempName(name string) bool {
	rest, ok := strings.CutPrefix(name, "upload_")
	if !ok || rest == "" {
		return false
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return false
		}
	}
	return true
}

// cleanupStaleSecretTemps removes leftover atomic-write temp files
// from the config and credentials directories. They contain
// secrets, so a crash mid-write must not leave them lying around
// indefinitely. The caller must hold the instance lock (server
// startup does, or has explicitly warned it could not), which
// guarantees no live drivestash process owns them.
//
// The match is deliberately narrow — only the exact temp shapes
// this program creates for KNOWN base names: the config file (and
// its .bak), oauth_tokens.json (and its .bak), service-account
// *.json files in the credentials dir, and the backup
// ".import-check-*" trial config, and ".sa-delete-*" staged
// service-account copies (credentials dir only; a crash mid
// account-deletion must not leave a private key staged aside). A
// user's own ".notes.tmp-1" or similar in a shared directory is
// never touched.
func cleanupStaleSecretTemps(configPath, credDir string) {
	removed := 0
	clean := func(dir string, bases []string, saJSON bool) {
		if dir == "" {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() || !isStaleSecretTempName(e.Name(), bases, saJSON) {
				continue
			}
			// Never remove through a symlink swapped in
			// under a temp name (round 34 low).
			if info, err := e.Info(); err != nil || !info.Mode().IsRegular() {
				continue
			}
			if err := os.Remove(filepath.Join(dir, e.Name())); err == nil {
				removed++
			}
		}
	}
	configDir := filepath.Dir(configPath)
	configBase := filepath.Base(configPath)
	clean(configDir, []string{configBase, configBase + ".bak"}, false)
	credBases := []string{"oauth_tokens.json", "oauth_tokens.json.bak"}
	if filepath.Clean(credDir) == filepath.Clean(configDir) {
		// Same directory serves both roles: one pass, union of bases.
		clean(credDir, append(credBases, configBase, configBase+".bak"), true)
	} else {
		clean(credDir, credBases, true)
	}
	if removed > 0 {
		log.Printf("Removed %d stale secret temp file(s)", removed)
	}
}

// isStaleSecretTempName reports whether name is an atomic-write temp
// for one of bases (".<base>.tmp-<random>"), a service-account temp
// (".<candidate>.tmp-<random>", credentials dir only — the candidate
// is judged by the shared folded definition, so a temp for
// "sa.j\u017fon" or "sa.JSON" is cleaned up like one for
// "sa.json" instead of leaving a private key behind), a backup
// trial config (".import-check-<random>"), or a staged
// service-account deletion copy (".sa-delete-<random>", credentials
// dir only). The random suffix os.CreateTemp appends is
// alphanumeric; anything else is not ours.
func isStaleSecretTempName(name string, bases []string, saJSON bool) bool {
	suffixOK := func(suffix string) bool {
		if suffix == "" {
			return false
		}
		for i := 0; i < len(suffix); i++ {
			c := suffix[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
				return false
			}
		}
		return true
	}
	if rest, ok := strings.CutPrefix(name, ".import-check-"); ok {
		return suffixOK(rest)
	}
	if saJSON {
		if rest, ok := strings.CutPrefix(name, ".sa-delete-"); ok {
			return suffixOK(rest)
		}
	}
	for _, base := range bases {
		if rest, ok := strings.CutPrefix(name, "."+base+".tmp-"); ok && suffixOK(rest) {
			return true
		}
	}
	if saJSON && strings.HasPrefix(name, ".") {
		if i := strings.LastIndex(name, ".tmp-"); i > 1 {
			return drive.IsServiceAccountCandidateFilename(name[1:i]) &&
				suffixOK(name[i+len(".tmp-"):])
		}
	}
	return false
}

const setPasswordUsage = "Usage: drivestash set-password [--clear-totp] [--clear-client-secret] [--] [password]"

// setPasswordArgs is the parsed `set-password` argument list.
// hasPassword distinguishes an explicit password argument from no
// argument (prompt): an empty argument is an error, never a prompt.
type setPasswordArgs struct {
	clearTOTP         bool
	clearClientSecret bool
	help              bool
	hasPassword       bool
	password          string
}

// parseSetPasswordArgs parses the set-password arguments. Known
// flags are --clear-totp / --clear-client-secret / --help / -h
// (flags may follow the password, as before). Any other argument
// starting with "-" — single-dash spellings like -clear-totp
// included — is an unknown-flag error, not a password: silently
// hashing "-clear-totp" as the password while leaving TOTP enabled
// is exactly the recovery footgun this rejects. A password that
// itself starts with "-" (including "--") goes after the "--"
// terminator, after which every argument is positional. An empty
// argument is an error rather than a prompt, so a script passing an
// unset variable fails instead of blocking on stdin.
func parseSetPasswordArgs(args []string) (setPasswordArgs, error) {
	var out setPasswordArgs
	positionalOnly := false
	for _, arg := range args {
		if !positionalOnly {
			switch arg {
			case "--":
				positionalOnly = true
				continue
			case "--clear-totp":
				out.clearTOTP = true
				continue
			case "--clear-client-secret":
				out.clearClientSecret = true
				continue
			case "--help", "-h":
				out.help = true
				return out, nil
			}
			if strings.HasPrefix(arg, "-") {
				return out, errors.New("Unknown flag (put -- before a password that starts with -; the argument is not echoed, it may be a mistyped password)")
			}
		}
		if arg == "" {
			return out, errors.New("Empty password argument (omit the argument to be prompted)")
		}
		if out.hasPassword {
			return out, errors.New("Too many arguments")
		}
		out.password = arg
		out.hasPassword = true
	}
	return out, nil
}

// runSetPassword implements
// `drivestash set-password [--clear-totp] [--clear-client-secret] [--] [password]`
// — the bootstrap / recovery step: bcrypt-hashes the password into
// oauth_config.json (atomically, every other key preserved), bumps
// the session version so every existing session is revoked, and
// optionally clears TOTP (lost authenticator recovery). It loads
// through LoadRecovery, so legacy config shapes and undecryptable
// stored secrets do not block recovery. A fresh install has no
// password, and login stays disabled until one is set.
func runSetPassword(cfgPath string, args []string) {
	parsed, err := parseSetPasswordArgs(args)
	if err != nil {
		log.Fatalf("%s. %s", startupErr(err), setPasswordUsage)
	}
	if parsed.help {
		fmt.Println(setPasswordUsage)
		fmt.Println("Sets the admin password, revokes all sessions, and with --clear-totp also disables two-factor authentication. --clear-client-secret drops a stored OAuth client secret that can no longer be decrypted. A password starting with - goes after --, e.g. set-password -- --my-password.")
		return
	}
	clearTOTP := parsed.clearTOTP
	clearClientSecret := parsed.clearClientSecret
	password := parsed.password
	// Same advisory lock the server holds: running set-password
	// against a live server fails here with "stop the server
	// first" instead of writing state the server overwrites from
	// memory. Acquired before the prompt so the operator is not
	// asked for a password that cannot be saved.
	instanceLock, err := config.AcquireInstanceLock(cfgPath)
	if err != nil {
		log.Fatalf("Cannot set the password: %s", startupErr(err))
	}
	defer instanceLock.Release()
	if !parsed.hasPassword {
		fmt.Fprint(os.Stderr, "New admin password (min. 12 characters): ")
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err != nil && line == "" {
			log.Fatalf("Failed to read the password: %s", startupErr(err))
		}
		password = strings.TrimRight(line, "\r\n")
	}
	// Min 12 counts runes, not bytes (round 34, matching
	// Settings/forced-change); max 72 stays bytes (bcrypt).
	if utf8.RuneCountInString(password) < 12 || len(password) > 72 {
		log.Fatalf("Password must be at least 12 characters and at most 72 bytes.")
	}
	if password == config.DefaultAdminPassword {
		log.Fatalf("Password must not be the public default %q; choose a different password.", config.DefaultAdminPassword)
	}

	cfg, err := config.LoadRecovery(cfgPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %s", startupErr(err))
	}
	for _, warning := range cfg.Warnings() {
		fmt.Fprintf(os.Stderr, "WARNING: %s\n", warning)
	}
	s := cfg.SettingsSnapshot()
	unchanged := s.AdminPasswordHash != "" && crypto.CompareHashPassword(s.AdminPasswordHash, password)
	// A stale must_change_password flag on a non-default hash
	// (hand-edited config, interrupted flag clear) must not
	// survive the "unchanged" shortcut: fall through to
	// SetAdminPassword, which clears the flag (and revokes
	// sessions) in one persist.
	if unchanged && !clearTOTP && !clearClientSecret && !cfg.MustChangePassword() {
		fmt.Println("Password is unchanged; nothing to do. (Use --clear-totp to also disable two-factor authentication.)")
		return
	}
	hash := s.AdminPasswordHash
	if !unchanged {
		var herr error
		hash, herr = crypto.HashPassword(password)
		if herr != nil {
			log.Fatalf("Failed to hash the password: %s", startupErr(herr))
		}
	}
	if _, err := cfg.SetAdminPassword(hash, clearTOTP, clearClientSecret); err != nil {
		log.Fatalf("Failed to write the configuration: %s", startupErr(err))
	}
	fmt.Printf("Admin password saved to %s\n", cfg.ConfigPath())
	fmt.Println("All existing sessions have been revoked.")
	if clearTOTP {
		fmt.Println("Two-factor authentication has been disabled; re-enable it in Settings.")
	}
	if clearClientSecret {
		fmt.Println("The stored OAuth client secret has been cleared; re-enter it in Settings.")
	}
	fmt.Println("You can now sign in to the admin panel with this username and password.")
}

// NewRouter wires every route behind the middleware chain
// (strip untrusted forwarded headers -> exact-origin CORS -> security
// headers -> host check).
//
// Rate limiting: authenticated routes place their limiter AFTER auth, so
// unauthenticated noise gets 401 without burning the admin's budget.
// Buckets: login (failures only), logout, read, general write, download, health,
// OAuth callback, and strict buckets for TOTP proof attempts, backup
// export/import, OAuth credential validation/storage, and settings
// changes / session revocation. Uploads additionally pass a concurrency
// semaphore. Every write route caps its body (middleware.MaxBody:
// declared-oversize 413 pre-handler, chunked counted as it arrives);
// body-ignoring routes drain under a deadline instead
// (middleware.MaxBodyIgnored); uploads get MaxUploadBytes plus
// multipart slack and no drain deadline.
func NewRouter(cfg *config.Config, pool *drive.Pool) http.Handler {
	m := middleware.New(cfg)
	// Authenticated routes also pass the forced default-password
	// gate (handlers.MustChangePasswordGate): while the public
	// ChangeMe password is in use only me/settings are reachable.
	requireAuth := middleware.RequireAuth(cfg)
	auth := func(next http.Handler) http.Handler {
		return requireAuth(handlers.MustChangePasswordGate(cfg, next))
	}
	downloadAuth := middleware.RequireDownloadAuthWithMustChange(cfg, mustChangeEffectiveProbe(cfg))

	loginLimiter := middleware.NewLimiter(5, 15*time.Minute, "Too many login attempts. Try again in 15 minutes.", true)
	// Logout gets its own bucket (round 13 low): it is reachable
	// unauthenticated, so sharing the general write bucket let
	// unauthenticated logout spam burn the admin's write budget
	// (and, behind a shared egress IP, lock real writes out).
	// 60/min is far above any human logout rate.
	logoutLimiter := middleware.NewLimiter(60, time.Minute, "Too many requests. Try again shortly.", false)
	readLimiter := middleware.NewLimiter(120, time.Minute, "Too many requests. Try again shortly.", false)
	writeLimiter := middleware.NewLimiter(240, time.Minute, "Too many requests. Try again shortly.", false)
	// Weighted: full download = 10, Range/inline = 1 (middleware.DownloadCost),
	// so 60 full downloads/min as before but range seeks are not each
	// charged as a whole download.
	downloadLimiter := middleware.NewLimiter(600, time.Minute, "Too many download requests. Try again shortly.", false)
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
	// Body-ignoring routes (logout, DELETEs, restore, ticket; their
	// step-up proof rides headers) drain-and-discard any body under
	// a deadline before the handler, so a slow trickle cannot hold
	// them. Uploads keep plain MaxBody: no drain, no short deadline
	// on the streaming route.
	ignoredBody := middleware.MaxBodyIgnored(1 << 20)
	backupBody := middleware.MaxBody(6 << 20)
	uploadCap := cfg.MaxUploadBytes()
	if uploadCap <= 0 {
		uploadCap = 16 << 30
	}
	// Saturating: a huge MAX_UPLOAD_BYTES (clamped in config, but
	// belt-and-braces here) plus multipart slack must not wrap
	// negative and drop the chunked-body cap.
	uploadBody := middleware.MaxBody(middleware.SaturatingAdd(uploadCap, 1<<20))

	mux := http.NewServeMux()

	// Pre-compress panel assets (brotli+gzip) in the
	// background so the first load is warm (round 34).
	handlers.WarmStaticAssets(cfg)

	// Shared static assets.
	mux.Handle("GET /style.css", handlers.StaticFile(cfg, "style.css"))
	mux.Handle("GET /logo.png", handlers.StaticFile(cfg, "logo.png"))
	mux.Handle("GET /theme-init.js", handlers.StaticFile(cfg, "theme-init.js"))
	mux.Handle("GET /passphrase-check.js", handlers.StaticFile(cfg, "passphrase-check.js"))
	mux.Handle("GET /fonts/ubuntu-400.woff2", handlers.StaticFile(cfg, "fonts/ubuntu-400.woff2"))
	mux.Handle("GET /fonts/ubuntu-500.woff2", handlers.StaticFile(cfg, "fonts/ubuntu-500.woff2"))

	// One full-admin panel at the root — no viewer page, no /admin path.
	mux.Handle("GET /{$}", handlers.PanelHTML(cfg))
	mux.Handle("GET /app.js", handlers.AppJS(cfg))
	mux.Handle("GET /config.js", handlers.ConfigJS(cfg))

	// Health (minimal unauthenticated body; detail only for the admin).
	mux.Handle("GET /api/health", healthLimiter.Wrap(handlers.Health(cfg, pool)))

	// Auth. Login is limited before auth (there is no session yet);
	// logout only clears a cookie but still gets its own budget
	// (see logoutLimiter).
	mux.Handle("POST /api/auth/login", loginLimiter.Wrap(smallBody(handlers.Login(cfg))))
	mux.Handle("POST /api/auth/logout", logoutLimiter.Wrap(ignoredBody(handlers.Logout(cfg))))
	mux.Handle("POST /api/auth/revoke-sessions", auth(settingsLimiter.Wrap(smallBody(handlers.RevokeSessions(cfg)))))
	mux.Handle("GET /api/auth/me", auth(readLimiter.Wrap(handlers.Me(cfg))))
	mux.Handle("GET /api/auth/google/login", auth(writeLimiter.Wrap(handlers.OAuthLogin(cfg, pool))))
	mux.Handle("GET /api/auth/google/callback", callbackLimiter.Wrap(handlers.OAuthCallback(cfg, pool)))

	// Storage pool (quota status, account removal).
	mux.Handle("GET /api/storage/status", auth(readLimiter.Wrap(handlers.StorageStatus(cfg, pool))))
	mux.Handle("DELETE /api/storage/accounts/{email}", auth(writeLimiter.Wrap(ignoredBody(handlers.DeleteAccount(cfg, pool)))))

	// Admin settings panel (runtime configuration).
	mux.Handle("GET /api/admin/settings", auth(readLimiter.Wrap(handlers.GetSettings(cfg))))
	mux.Handle("POST /api/admin/settings", auth(settingsLimiter.Wrap(smallBody(handlers.UpdateSettings(cfg, pool)))))

	// Guided Google OAuth setup (wizard validation + credential storage).
	mux.Handle("POST /api/admin/oauth/validate", auth(oauthLimiter.Wrap(smallBody(handlers.ValidateOAuth(cfg)))))
	mux.Handle("POST /api/admin/oauth/credentials", auth(oauthLimiter.Wrap(smallBody(handlers.UpdateOAuthCredentials(cfg, pool)))))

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
	mux.Handle("DELETE /api/files/{file_id}", auth(writeLimiter.Wrap(ignoredBody(handlers.DeleteFile(cfg, pool)))))
	mux.Handle("POST /api/files/{file_id}/restore", auth(writeLimiter.Wrap(ignoredBody(handlers.RestoreFile(cfg, pool)))))
	mux.Handle("GET /api/admin/audit", auth(readLimiter.Wrap(handlers.AuditTrail(cfg))))
	mux.Handle("DELETE /api/admin/audit", auth(writeLimiter.Wrap(ignoredBody(handlers.ClearAuditTrail(cfg)))))

	// Downloads (ticket + streaming proxy with ranges). The download
	// limiter sits after ticket/session auth.
	mux.Handle("POST /api/download/{file_id}/ticket", auth(writeLimiter.Wrap(ignoredBody(handlers.DownloadTicket(cfg)))))
	mux.Handle("GET /api/download/{file_id}", downloadAuth(downloadLimiter.WrapWeighted(handlers.Download(cfg, pool), middleware.DownloadCost)))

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

	// Flood limiter outermost inside the middleware chain: 404/401
	// floods count, successful static/API traffic is free. The
	// panel shell, its assets, health and login bypass the flood
	// bucket: they carry their own limiters (login/health) or are
	// cheap static files, and behind a shared NAT/CGNAT egress one
	// noisy neighbour's error flood must not 429 the admin out of
	// the login page itself.
	flood := middleware.NewFloodLimiter()
	flooded := flood.Wrap(mux)
	return m.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if floodExempt(r) {
			mux.ServeHTTP(w, r)
			return
		}
		flooded.ServeHTTP(w, r)
	}))
}

// mustChangeEffectiveProbe returns the effective forced-change
// verdict for RequireDownloadAuth: cfg's persisted/override flag
// OR the handlers-level in-memory override set when a legacy
// ChangeMe login could not persist the flag (round 13 M2 — the
// download route previously consulted cfg alone, so a session
// gated everywhere else by the in-memory override could still
// download). The override itself is unexported in handlers (which
// imports middleware, so middleware cannot read it), but the
// exported MustChangePasswordGate already embodies the effective
// verdict, so the probe runs the gate against a sentinel handler:
// reaching the sentinel means no forced change is pending, being
// refused means one is. The probe request is a fixed download
// path (never one of the gate's allowed me/settings paths) and is
// only ever read by the gate, so one instance is shared across
// goroutines; the per-call writer is the only allocation, and the
// check runs only when an admin session actually presents on the
// download route (ticket downloads skip it). If handlers ever
// exports the effective verdict directly, replace this probe with
// that accessor.
func mustChangeEffectiveProbe(cfg *config.Config) func() bool {
	gate := handlers.MustChangePasswordGate(cfg, http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if pw, ok := w.(*mustChangeProbeWriter); ok {
				pw.passed = true
			}
		}))
	probeReq := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Path: "/api/download/probe"},
		Header: http.Header{},
	}
	return func() bool {
		pw := &mustChangeProbeWriter{}
		gate.ServeHTTP(pw, probeReq)
		return !pw.passed
	}
}

// mustChangeProbeWriter is the discard ResponseWriter for
// mustChangeEffectiveProbe: the gate's refusal body goes nowhere,
// and passed records whether the sentinel was reached.
type mustChangeProbeWriter struct {
	header http.Header
	passed bool
}

func (w *mustChangeProbeWriter) Header() http.Header {
	if w.header == nil {
		w.header = http.Header{}
	}
	return w.header
}

func (w *mustChangeProbeWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *mustChangeProbeWriter) WriteHeader(int)             {}

// floodExempt reports whether r skips the flood limiter (see
// NewRouter): panel shell + static assets, health, and login.
func floodExempt(r *http.Request) bool {
	// Method-checked: path-only exemption let any method (POST /
	// DELETE /app.js, ...) bypass the flood bucket and its
	// per-IP concurrency cap, even though only the shell/assets
	// GETs, health GET and login POST are the cheap/own-limited
	// routes the exemption exists for.
	switch r.URL.Path {
	case "/", "/app.js", "/style.css", "/logo.png", "/theme-init.js",
		"/passphrase-check.js",
		"/config.js", "/fonts/ubuntu-400.woff2", "/fonts/ubuntu-500.woff2",
		"/api/health":
		return r.Method == http.MethodGet || r.Method == http.MethodHead
	case "/api/auth/login":
		return r.Method == http.MethodPost
	}
	return false
}
