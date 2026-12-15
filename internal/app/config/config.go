// Package config mirrors the config loading from the original Node version (lines 15-133).
package config

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"xarchive/internal/app/crypto"
)

// Config holds the entire runtime configuration, mirroring the original Node version state.
// Fields mutable through the admin settings panel are guarded by mu.
type Config struct {
	mu *sync.RWMutex
	// writeMu serializes whole multi-step config mutations (settings,
	// TOTP, session bumps, backup import) so a concurrent write cannot
	// interleave between the file write and the in-memory swap. Every
	// public mutator takes writeMu before mu; LockWrites exposes it to
	// the backup import/export handlers, which must hold it across
	// config+token file replacement. The *Locked variants assume the
	// caller already holds it.
	writeMu *sync.Mutex
	// strictTrial marks a LoadStrict trial config (backup import):
	// environment secret overrides are ignored so the file's own keys
	// are what get validated, and nothing is minted or written.
	strictTrial bool
	// Env-override tracking: values sourced from the environment win
	// over the file at runtime but are never persisted back into it
	// (an env secret must not leak into oauth_config.json or backups).
	envTokenKey        bool
	envAdminDomainOnly bool
	envBackendURL      bool
	envAuthURL         bool
	envCap             bool

	secretKey              string
	tokenKey               string
	rootFolderID           string
	clientID               string
	clientSecret           string
	redirectURI            string
	adminPasswordHash      string
	adminUsername          string
	sessionVersion         int64
	totpSecret             string
	totpLastCounter        int64
	primaryDownloadAccount string
	accountStorageCapBytes int64
	capConfigured          bool
	maxUploadBytes         int64
	uploadTmpDir           string
	credentialsDir         string
	staticDir              string
	baseDir                string
	path                   string
	backendURL             string
	authURL                string
	port                   string
	bindAddr               string
	appDomain              string
	apiHost                string
	adminDomainOnly        bool
}

// defaultString returns s if non-empty, else def.
func defaultString(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// normalizeAppDomain canonicalizes APP_DOMAIN (scheme/port/path/case/
// trailing dot stripped) so every consumer sees the same host. Mirrors
// middleware.NormalizeAppDomain; duplicated to avoid an import cycle.
func normalizeAppDomain(raw string) string {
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
	return s
}

// Load reads oauth_config.json and env vars. It fails fast: a corrupt or
// unreadable config file, an undecryptable client_secret, or secrets that
// cannot be persisted are startup errors, never silent fallbacks — running
// with ephemeral keys would make stored OAuth tokens unreadable after the
// next restart. A missing config file is fine (fresh install); defaults and
// environment variables apply, and ensureSecrets creates the file.
func Load(cfgPath string) (*Config, error) {
	cfg, err := loadCommon(cfgPath, false)
	if err != nil {
		return nil, err
	}
	if err := cfg.ensureSecrets(); err != nil {
		return nil, fmt.Errorf("persisting generated secrets to %s: %w", cfg.path, err)
	}
	return cfg, nil
}

func loadCommon(cfgPath string, strictTrial bool) (*Config, error) {
	cfg := &Config{
		strictTrial:    strictTrial,
		mu:             &sync.RWMutex{},
		writeMu:        &sync.Mutex{},
		secretKey:      "SUPER_SECRET_SECURITY_KEY_CHANGE_ME",
		rootFolderID:   "YOUR_SHARED_ROOT_FOLDER_ID_HERE",
		adminUsername:  "admin",
		maxUploadBytes: 16 * 1024 * 1024 * 1024,
		uploadTmpDir:   "/tmp",
		port:           defaultString(os.Getenv("PORT"), "3098"),
		bindAddr:       defaultString(os.Getenv("BIND_ADDR"), "127.0.0.1"),
		appDomain:      normalizeAppDomain(defaultString(os.Getenv("APP_DOMAIN"), "example.com")),
	}
	if cfg.appDomain == "" {
		cfg.appDomain = "example.com"
	}
	cfg.apiHost = "api." + cfg.appDomain
	abs, err := filepath.Abs(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("config path %q: %w", cfgPath, err)
	}
	cfg.path = abs
	// Static assets and the default credentials/ live next to the binary
	// (or $BASE_DIR), not next to the config file.
	cfg.baseDir = os.Getenv("BASE_DIR")
	if cfg.baseDir == "" {
		if exe, eerr := os.Executable(); eerr == nil {
			exeDir := filepath.Dir(exe)
			if _, serr := os.Stat(filepath.Join(exeDir, "static")); serr == nil {
				cfg.baseDir = exeDir
			} else {
				cfg.baseDir, _ = os.Getwd()
			}
		} else {
			cfg.baseDir, _ = os.Getwd()
		}
	}
	cfg.staticDir = filepath.Join(cfg.baseDir, "static")
	cfg.credentialsDir = os.Getenv("CREDENTIALS_DIR")
	if cfg.credentialsDir == "" {
		cfg.credentialsDir = filepath.Join(cfg.baseDir, "credentials")
	}
	if err := cfg.loadConfigFile(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// LoadStrict trial-loads a config file for backup import validation. It
// never mints keys and never writes the file: a config missing a usable
// secret_key/token_encryption_key is an error, not an invitation to
// generate fresh keys that would make the backup's tokens undecryptable.
// Environment secret overrides are ignored so the backup's own keys are
// validated. The returned Config is throwaway; only its error (and, for
// the caller, the validated values) matter.
func LoadStrict(cfgPath string) (*Config, error) {
	cfg, err := loadCommon(cfgPath, true)
	if err != nil {
		return nil, err
	}
	if cfg.secretKey == "" || cfg.secretKey == "SUPER_SECRET_SECURITY_KEY_CHANGE_ME" {
		return nil, fmt.Errorf("config has no usable secret_key")
	}
	if cfg.tokenKey == "" {
		return nil, fmt.Errorf("config has no token_encryption_key")
	}
	return cfg, nil
}

// LockWrites acquires the config write mutex and returns the unlock
// function. Backup import/export hold it across the whole
// config+tokens replacement/snapshot so settings/TOTP/session writes
// cannot interleave. While holding it, use only the *Locked variants
// (ReloadFromDiskLocked, SetSessionVersionLocked); the plain mutators
// would deadlock trying to take writeMu again.
func (c *Config) LockWrites() func() {
	c.writeMu.Lock()
	return c.writeMu.Unlock
}

// TokenKeyFromEnv reports whether the effective token encryption key
// came from TOKEN_ENCRYPTION_KEY rather than the config file. Such a
// key is never persisted, so a backup export cannot include it.
func (c *Config) TokenKeyFromEnv() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.envTokenKey
}

// EnvLockedKeys lists settings currently overridden by environment
// variables; edits to them in the panel do not take effect (and are not
// persisted) until the variable is unset.
func (c *Config) EnvLockedKeys() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out []string
	if c.envTokenKey {
		out = append(out, "token_encryption_key")
	}
	if c.envAdminDomainOnly {
		out = append(out, "admin_domain_only")
	}
	if c.envBackendURL {
		out = append(out, "backend_url")
	}
	if c.envAuthURL {
		out = append(out, "auth_url")
	}
	if c.envCap {
		out = append(out, "account_storage_cap_bytes")
	}
	return out
}

// decodeRawObject parses a JSON object preserving numbers exactly
// (UseNumber) so unknown keys — including big integers Go does not
// model — round-trip byte-for-byte through a rewrite instead of being
// mangled by float64.
func decodeRawObject(data []byte) (map[string]interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	raw := map[string]interface{}{}
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, fmt.Errorf("top level is not a JSON object")
	}
	if dec.More() {
		return nil, fmt.Errorf("trailing data after JSON object")
	}
	return raw, nil
}

func (c *Config) loadConfigFile() error {
	raw := map[string]interface{}{}
	data, err := os.ReadFile(c.path)
	switch {
	case err == nil:
		parsed, perr := decodeRawObject(data)
		if perr != nil {
			return fmt.Errorf("parsing %s: %w", c.path, perr)
		}
		raw = parsed
	case os.IsNotExist(err):
		// Fresh install: defaults + environment apply; ensureSecrets
		// creates the file with generated keys.
	default:
		return fmt.Errorf("reading %s: %w", c.path, err)
	}

	// Known keys are strictly typed: a type-confused value (client_id as
	// a number, admin_domain_only as an object) is a startup error, not
	// a silent fallback to the default. Unknown keys are preserved
	// untouched by persistLocked.
	var typeErr error
	setStr := func(dst *string, key string) {
		v, present := raw[key]
		if !present || typeErr != nil {
			return
		}
		str, ok := v.(string)
		if !ok {
			typeErr = fmt.Errorf("%s must be a string", key)
			return
		}
		*dst = str
	}

	// strictInt64 parses integer counters (session_version,
	// totp_last_counter, account_storage_cap_bytes). A corrupt value is
	// a startup error, never a silent 0 that would resurrect revoked
	// sessions or replayed codes. The bound keeps values exactly
	// representable in a JWT's float64 claims.
	strictInt64 := func(key string) (int64, bool, error) {
		v, present := raw[key]
		if !present {
			return 0, false, nil
		}
		switch n := v.(type) {
		case json.Number:
			parsed, err := n.Int64()
			if err != nil || parsed < 0 || parsed > 1<<53-1 {
				return 0, true, fmt.Errorf("%s must be a non-negative integer", key)
			}
			return parsed, true, nil
		case string:
			parsed, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
			if err != nil || parsed < 0 || parsed > 1<<53-1 {
				return 0, true, fmt.Errorf("%s must be a non-negative integer", key)
			}
			return parsed, true, nil
		default:
			return 0, true, fmt.Errorf("%s must be a non-negative integer", key)
		}
	}

	setStr(&c.clientID, "client_id")
	setStr(&c.clientSecret, "client_secret")
	// Key for encrypting OAuth tokens at rest (drive/tokens.go). Derived from
	// this value; rotating it makes stored tokens undecryptable.
	setStr(&c.tokenKey, "token_encryption_key")
	setStr(&c.redirectURI, "redirect_uri")
	setStr(&c.secretKey, "secret_key")
	setStr(&c.adminPasswordHash, "admin_password_hash")
	setStr(&c.adminUsername, "admin_username")
	setStr(&c.totpSecret, "totp_secret")
	setStr(&c.rootFolderID, "root_folder_id")
	setStr(&c.primaryDownloadAccount, "primary_download_account")
	setStr(&c.backendURL, "backend_url")
	setStr(&c.authURL, "auth_url")
	if typeErr != nil {
		return typeErr
	}

	// Environment overrides win over the file and are applied only after
	// the file values (ADMIN_DOMAIN_ONLY previously lost to the file).
	// A strict trial load (backup import) ignores the env secret so the
	// backup's own key is what gets validated.
	c.envTokenKey = false
	if !c.strictTrial {
		if env := os.Getenv("TOKEN_ENCRYPTION_KEY"); env != "" {
			c.tokenKey = env
			c.envTokenKey = true
		}
	}

	// client_secret / totp_secret are stored encrypted at rest
	// (AES-256-GCM, same key as the token store). Legacy plaintext is
	// readable as-is and re-encrypted on the next write. An encrypted
	// value that cannot be opened means the encryption key does not
	// match the stored data: fail fast instead of silently dropping
	// the credential.
	for _, field := range []struct {
		name string
		dst  *string
	}{
		{"client_secret", &c.clientSecret},
		{"totp_secret", &c.totpSecret},
	} {
		if !strings.HasPrefix(*field.dst, crypto.EncPrefix) {
			continue
		}
		aead, aerr := crypto.NewSecretAEAD(c.secretKeyForEncryption())
		if aerr != nil {
			return fmt.Errorf("preparing %s decryption: %w", field.name, aerr)
		}
		dec, derr := crypto.DecryptSecret(aead, *field.dst)
		if derr != nil {
			return fmt.Errorf("decrypting %s (encryption key mismatch?): %w", field.name, derr)
		}
		*field.dst = dec
	}

	if v, ok, err := strictInt64("session_version"); err != nil {
		return err
	} else if ok {
		c.sessionVersion = v
	}
	if v, ok, err := strictInt64("totp_last_counter"); err != nil {
		return err
	} else if ok {
		c.totpLastCounter = v
	}

	// admin_domain_only: localhost/IP access to the admin panel is allowed by
	// default; when true, only hosts under APP_DOMAIN can open it.
	switch v := raw["admin_domain_only"].(type) {
	case nil:
	case bool:
		c.adminDomainOnly = v
	case string:
		parsed, ok := parseBoolStrict(v)
		if !ok {
			return fmt.Errorf("admin_domain_only must be a boolean")
		}
		c.adminDomainOnly = parsed
	default:
		return fmt.Errorf("admin_domain_only must be a boolean")
	}
	c.envAdminDomainOnly = false
	if env := os.Getenv("ADMIN_DOMAIN_ONLY"); env != "" {
		c.adminDomainOnly = parseBoolLoose(env)
		c.envAdminDomainOnly = true
	}

	// Cap storage per-akun: env menang atas config; 0 = unlimited.
	// Default (tidak configured di env atau config): 13 GiB — mirip the original Node version.
	if v, ok, err := strictInt64("account_storage_cap_bytes"); err != nil {
		return err
	} else if ok {
		c.accountStorageCapBytes = v
		c.capConfigured = true
	}
	c.envCap = false
	if env := os.Getenv("ACCOUNT_STORAGE_CAP_BYTES"); env != "" {
		if n, err := strconv.ParseInt(env, 10, 64); err == nil && n >= 0 {
			c.accountStorageCapBytes = n
			c.capConfigured = true
			c.envCap = true
		}
	}
	if !c.capConfigured {
		c.accountStorageCapBytes = 13 * 1024 * 1024 * 1024
		c.capConfigured = true
	}

	// MAX_UPLOAD_BYTES: the original Node version memakai `parseInt(env) || 16GiB`, jadi env 0
	// jatuh ke default. 0 bukan "unlimited" di mari untuk parity.
	if v := os.Getenv("MAX_UPLOAD_BYTES"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			c.maxUploadBytes = n
		}
	}
	c.uploadTmpDir = defaultString(os.Getenv("UPLOAD_TMP_DIR"), "/tmp")

	// Backend URL is optional: empty means the frontend uses its own origin,
	// so a separate API host (nginx proxy) is only needed when you want one.
	c.envBackendURL = false
	if env := os.Getenv("BACKEND_URL"); env != "" {
		c.backendURL = env
		c.envBackendURL = true
	}
	c.envAuthURL = false
	if env := os.Getenv("AUTH_URL"); env != "" {
		c.authURL = env
		c.envAuthURL = true
	}

	fmt.Printf("Konfigurasi dimuat. Root Folder ID: %s\n", c.rootFolderID)
	if c.accountStorageCapBytes > 0 {
		fmt.Printf("Per-account storage cap active: %s (accounts stop being picked for uploads at this cap).\n", formatBytes(c.accountStorageCapBytes))
	} else {
		fmt.Println("Per-account storage cap: off (using each account's real quota).")
	}
	return nil
}

// parseBoolStrict accepts only recognized boolean spellings.
func parseBoolStrict(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	}
	return false, false
}

// writeFileAtomicSync writes data to path via a unique temp file in the
// same directory, fsyncs it, renames over path, and fsyncs the
// directory so the rename itself survives a crash. The file is 0600.
// The directory must already exist: silently creating a typo'd config
// path would mint fresh secrets in the wrong place.
func writeFileAtomicSync(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmpFile, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	defer os.Remove(tmp)
	if err := tmpFile.Chmod(0o600); err != nil {
		tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ensureSecrets writes a fresh SECRET_KEY and TOKEN_ENCRYPTION_KEY to
// oauth_config.json when either is missing (same survive-restart semantics as
// the original Node version lines 105-122). Atomic via temp-file rename, file stays 0600.
// The token key encrypts the OAuth tokens in oauth_tokens.json; losing it
// makes those tokens undecryptable, so it is persisted alongside secret_key.
// A key supplied via TOKEN_ENCRYPTION_KEY is never written to the file.
func (c *Config) ensureSecrets() error {
	secretOK := c.secretKey != "" && c.secretKey != "SUPER_SECRET_SECURITY_KEY_CHANGE_ME"
	tokenOK := c.tokenKey != ""
	mintedSecret, mintedToken := false, false
	if !secretOK {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return fmt.Errorf("gagal membuat secret key: %w", err)
		}
		c.secretKey = fmt.Sprintf("%x", b)
		mintedSecret = true
	}
	if !tokenOK {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return fmt.Errorf("gagal membuat token encryption key: %w", err)
		}
		c.tokenKey = fmt.Sprintf("%x", b)
		mintedToken = true
	}

	raw := map[string]interface{}{}
	data, err := os.ReadFile(c.path)
	switch {
	case err == nil:
		parsed, perr := decodeRawObject(data)
		if perr != nil {
			return perr
		}
		raw = parsed
	case os.IsNotExist(err):
		// Fresh install: create the file with both keys.
	default:
		return err
	}

	changed := false
	if mintedSecret {
		raw["secret_key"] = c.secretKey
		changed = true
	}
	if mintedToken && !c.envTokenKey {
		raw["token_encryption_key"] = c.tokenKey
		changed = true
	}
	// Migrate legacy plaintext secrets to encrypted at rest. The
	// in-memory values are plaintext (loadConfigFile decrypted any
	// enc:v1: form), so re-seal whenever the stored form is plaintext —
	// or whenever a key was just minted, because a value sealed under
	// the old fallback key (secret_key, when no token key existed)
	// would be undecryptable under the new token key.
	for _, field := range []struct {
		key   string
		plain string
	}{
		{"client_secret", c.clientSecret},
		{"totp_secret", c.totpSecret},
	} {
		if field.plain == "" {
			continue
		}
		stored, _ := raw[field.key].(string)
		if strings.HasPrefix(stored, crypto.EncPrefix) && !mintedToken && !mintedSecret {
			continue
		}
		aead, aerr := crypto.NewSecretAEAD(c.secretKeyForEncryption())
		if aerr != nil {
			return aerr
		}
		enc, eerr := crypto.EncryptSecret(aead, field.plain)
		if eerr != nil {
			return eerr
		}
		raw[field.key] = enc
		changed = true
	}
	if !changed {
		// Tighten permissions on an existing config that may predate
		// 0600 handling; it holds the keys to every stored secret.
		if info, serr := os.Stat(c.path); serr == nil && info.Mode().Perm()&0o077 != 0 {
			_ = os.Chmod(c.path, 0o600)
		}
		return nil
	}

	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	if err := writeFileAtomicSync(c.path, out); err != nil {
		return err
	}
	if mintedSecret || mintedToken {
		fmt.Println("A new SECRET_KEY was generated automatically for JWT security.")
		fmt.Println("Token encryption key dibuat untuk enkripsi token OAuth di oauth_tokens.json.")
	}
	return nil
}

// secretKeyForEncryption returns the key used to encrypt secrets at rest:
// token_encryption_key when set, otherwise secret_key (the same derivation the
// Drive token store uses, so one key protects every stored secret).
func (c *Config) secretKeyForEncryption() string {
	if c.tokenKey != "" {
		return c.tokenKey
	}
	return c.secretKey
}

// formatBytes implements formatBytesServer (binary units, 1 decimal).
func formatBytes(n int64) string {
	if n <= 0 {
		return "unlimited"
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	var f float64 = float64(n)
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}

// Getters. Fields that ApplySettings can mutate take the read lock; the rest
// never change after Load.
func (c *Config) SecretKey() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.secretKey
}

// TokenKey returns the secret used to encrypt OAuth tokens at rest. It is
// persisted in oauth_config.json and must survive restarts; losing it makes
// the stored tokens undecryptable.
func (c *Config) TokenKey() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.tokenKey
}

func (c *Config) RootFolderID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.rootFolderID
}

func (c *Config) ClientID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.clientID
}

func (c *Config) ClientSecret() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.clientSecret
}

func (c *Config) RedirectURI() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.redirectURI
}

func (c *Config) AdminPasswordHash() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.adminPasswordHash
}

func (c *Config) AdminUsername() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.adminUsername
}

func (c *Config) PrimaryDownloadAccount() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.primaryDownloadAccount
}

func (c *Config) AccountStorageCapBytes() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.accountStorageCapBytes
}

func (c *Config) MaxUploadBytes() int64  { return c.maxUploadBytes }
func (c *Config) UploadTmpDir() string   { return c.uploadTmpDir }
func (c *Config) CredentialsDir() string { return c.credentialsDir }
func (c *Config) StaticDir() string      { return c.staticDir }
func (c *Config) BaseDir() string        { return c.baseDir }
func (c *Config) ConfigPath() string     { return c.path }
func (c *Config) Port() string           { return c.port }
func (c *Config) BindAddr() string       { return c.bindAddr }
func (c *Config) AppDomain() string      { return c.appDomain }
func (c *Config) APIHost() string        { return c.apiHost }

// AdminDomainOnly reports whether the admin panel may only be opened from a
// host under APP_DOMAIN (localhost/IP are blocked).
func (c *Config) AdminDomainOnly() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.adminDomainOnly
}

// BackendURL returns the stored backend URL. It may be empty: the frontend
// then falls back to its own origin, so a separate API host is optional.
func (c *Config) BackendURL() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.backendURL
}

// parseBoolLoose accepts the common truthy spellings used in env/config files.
func parseBoolLoose(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func (c *Config) AuthURL() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.authURL
}

// FormatBytes exposes the shared human-readable byte formatter.
func (c *Config) FormatBytes(n int64) string { return formatBytes(n) }

// Settings is the mutable subset of Config that the admin settings panel
// controls at runtime. Values are the raw stored ones (BackendURL/AuthURL may
// be empty, meaning "computed default" / "page origin").
type Settings struct {
	RootFolderID           string
	PrimaryDownloadAccount string
	AccountStorageCapBytes int64
	AdminUsername          string
	AdminPasswordHash      string
	AdminDomainOnly        bool
	ClientID               string
	ClientSecret           string
	RedirectURI            string
	BackendURL             string
	AuthURL                string
}

// SettingsSnapshot copies the current mutable settings under the read lock.
func (c *Config) SettingsSnapshot() Settings {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return Settings{
		RootFolderID:           c.rootFolderID,
		PrimaryDownloadAccount: c.primaryDownloadAccount,
		AccountStorageCapBytes: c.accountStorageCapBytes,
		AdminUsername:          c.adminUsername,
		AdminPasswordHash:      c.adminPasswordHash,
		AdminDomainOnly:        c.adminDomainOnly,
		ClientID:               c.clientID,
		ClientSecret:           c.clientSecret,
		RedirectURI:            c.redirectURI,
		BackendURL:             c.backendURL,
		AuthURL:                c.authURL,
	}
}

// ErrSettingsConflict reports a lost-update race: the settings changed
// between the caller's snapshot and its apply, so applying would
// silently overwrite the intervening change (e.g. a password change).
var ErrSettingsConflict = errors.New("settings changed concurrently; reload and retry")

// ErrTOTPAlreadyEnabled / ErrTOTPNotEnabled report atomic TOTP
// check-and-set races.
var (
	ErrTOTPAlreadyEnabled = errors.New("two-factor authentication is already enabled")
	ErrTOTPNotEnabled     = errors.New("two-factor authentication is not enabled")
)

func (c *Config) settingsLocked() Settings {
	return Settings{
		RootFolderID:           c.rootFolderID,
		PrimaryDownloadAccount: c.primaryDownloadAccount,
		AccountStorageCapBytes: c.accountStorageCapBytes,
		AdminUsername:          c.adminUsername,
		AdminPasswordHash:      c.adminPasswordHash,
		AdminDomainOnly:        c.adminDomainOnly,
		ClientID:               c.clientID,
		ClientSecret:           c.clientSecret,
		RedirectURI:            c.redirectURI,
		BackendURL:             c.backendURL,
		AuthURL:                c.authURL,
	}
}

func (c *Config) setSettingsLocked(s Settings) {
	c.rootFolderID = s.RootFolderID
	c.primaryDownloadAccount = s.PrimaryDownloadAccount
	c.accountStorageCapBytes = s.AccountStorageCapBytes
	c.adminUsername = s.AdminUsername
	c.adminPasswordHash = s.AdminPasswordHash
	c.adminDomainOnly = s.AdminDomainOnly
	c.clientID = s.ClientID
	c.clientSecret = s.ClientSecret
	c.redirectURI = s.RedirectURI
	c.backendURL = s.BackendURL
	c.authURL = s.AuthURL
	// Environment overrides stay effective live; panel edits to them
	// neither take effect nor persist until the variable is unset.
	if c.envAdminDomainOnly {
		c.adminDomainOnly = parseBoolLoose(os.Getenv("ADMIN_DOMAIN_ONLY"))
	}
	if c.envBackendURL {
		c.backendURL = os.Getenv("BACKEND_URL")
	}
	if c.envAuthURL {
		c.authURL = os.Getenv("AUTH_URL")
	}
	if c.envCap {
		if n, err := strconv.ParseInt(os.Getenv("ACCOUNT_STORAGE_CAP_BYTES"), 10, 64); err == nil && n >= 0 {
			c.accountStorageCapBytes = n
		}
	}
}

// ApplySettings swaps in new values and persists them to oauth_config.json.
// The values are live immediately (no restart); if the file write fails the
// in-memory state is reverted so the file stays authoritative.
func (c *Config) ApplySettings(s Settings) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.applySettingsLocked(nil, s, false)
	return err
}

// ApplySettingsCAS is ApplySettings guarded against lost updates: it
// applies only if the current settings still equal prev (the snapshot
// the caller based its edit on), else ErrSettingsConflict. With
// bumpSessionVersion the session version is incremented in the same
// single persist, so a credential change and the revocation of other
// sessions are atomic — no window where the new password is live but
// old sessions still work. Returns the resulting session version.
func (c *Config) ApplySettingsCAS(prev, next Settings, bumpSessionVersion bool) (int64, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.applySettingsLocked(&prev, next, bumpSessionVersion)
}

// applySettingsLocked assumes writeMu is held.
func (c *Config) applySettingsLocked(prev *Settings, next Settings, bump bool) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.settingsLocked()
	if prev != nil && *prev != cur {
		return c.sessionVersion, ErrSettingsConflict
	}
	prevSV := c.sessionVersion
	c.setSettingsLocked(next)
	if bump {
		c.sessionVersion++
	}
	if err := c.persistLocked(); err != nil {
		c.setSettingsLocked(cur)
		// setSettingsLocked re-applies env overrides; cur already held
		// the effective values, so this restores them exactly.
		c.sessionVersion = prevSV
		return prevSV, err
	}
	return c.sessionVersion, nil
}

// persistLocked writes the current settings into oauth_config.json, keeping
// keys unknown to Go (e.g. public_share) intact, leaving a .bak copy of
// the previous file (atomically, 0600), and swapping atomically via
// rename with fsync. Values sourced from the environment are never
// written back: for env-overridden keys the file's previous value (if
// any) is preserved untouched. Must be called with c.mu held.
func (c *Config) persistLocked() error {
	raw := map[string]interface{}{}
	data, err := os.ReadFile(c.path)
	switch {
	case err == nil:
		parsed, perr := decodeRawObject(data)
		if perr != nil {
			return fmt.Errorf("reading the existing oauth_config.json: %w", perr)
		}
		raw = parsed
		// Backup of the pre-change file; failure is reported rather
		// than silently proceeding without a recovery copy.
		if berr := writeFileAtomicSync(c.path+".bak", data); berr != nil {
			return fmt.Errorf("writing oauth_config.json.bak: %w", berr)
		}
	case os.IsNotExist(err):
		// Fresh file; secret_key/token key are written below.
	default:
		return fmt.Errorf("reading oauth_config.json: %w", err)
	}

	encSecret, err := c.encryptedSecretLocked(c.clientSecret)
	if err != nil {
		return fmt.Errorf("encrypting client_secret: %w", err)
	}
	raw["secret_key"] = c.secretKey
	if c.envTokenKey {
		// Never persist the env secret; keep whatever the file held.
	} else if c.tokenKey != "" {
		raw["token_encryption_key"] = c.tokenKey
	}
	raw["root_folder_id"] = c.rootFolderID
	raw["primary_download_account"] = c.primaryDownloadAccount
	if !c.envCap {
		raw["account_storage_cap_bytes"] = c.accountStorageCapBytes
	}
	raw["admin_username"] = c.adminUsername
	raw["admin_password_hash"] = c.adminPasswordHash
	if !c.envAdminDomainOnly {
		raw["admin_domain_only"] = c.adminDomainOnly
	}
	raw["client_id"] = c.clientID
	raw["client_secret"] = encSecret
	raw["redirect_uri"] = c.redirectURI
	if !c.envBackendURL {
		raw["backend_url"] = c.backendURL
	}
	if !c.envAuthURL {
		raw["auth_url"] = c.authURL
	}
	raw["session_version"] = c.sessionVersion
	encTOTP, err := c.encryptedSecretLocked(c.totpSecret)
	if err != nil {
		return fmt.Errorf("encrypting totp_secret: %w", err)
	}
	if encTOTP != "" {
		raw["totp_secret"] = encTOTP
		raw["totp_last_counter"] = c.totpLastCounter
	} else {
		delete(raw, "totp_secret")
		delete(raw, "totp_last_counter")
	}

	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	return writeFileAtomicSync(c.path, out)
}

// encryptedSecretLocked seals a secret for storage. The in-memory value
// is always plaintext, so it is always encrypted — even when the
// plaintext itself happens to start with the enc:v1: prefix, which must
// not be mistaken for already-sealed ciphertext. Must be called with
// c.mu held.
func (c *Config) encryptedSecretLocked(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	aead, err := crypto.NewSecretAEAD(c.secretKeyForEncryption())
	if err != nil {
		return "", err
	}
	return crypto.EncryptSecret(aead, plain)
}

// ApplyOAuthCredentials updates only the Google OAuth client settings and
// persists them. The setup wizard uses it so saving credentials cannot disturb
// any other setting. An empty clientSecret keeps the stored secret.
func (c *Config) ApplyOAuthCredentials(clientID, clientSecret, redirectURI string) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()

	prev := Settings{
		ClientID:     c.clientID,
		ClientSecret: c.clientSecret,
		RedirectURI:  c.redirectURI,
	}
	if clientSecret == "" {
		clientSecret = c.clientSecret
	}
	c.clientID = clientID
	c.clientSecret = clientSecret
	c.redirectURI = redirectURI

	if err := c.persistLocked(); err != nil {
		c.clientID = prev.ClientID
		c.clientSecret = prev.ClientSecret
		c.redirectURI = prev.RedirectURI
		return err
	}
	return nil
}

// SessionVersion is the current session generation. Admin JWTs carry it as
// the sv claim; bumping it revokes every outstanding session at once.
func (c *Config) SessionVersion() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sessionVersion
}

// BumpSessionVersion increments and persists the session version, revoking
// all admin sessions (cookie and Bearer). Reverts on write failure.
func (c *Config) BumpSessionVersion() (int64, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.bumpSessionVersionLocked()
}

// bumpSessionVersionLocked assumes writeMu is held.
func (c *Config) bumpSessionVersionLocked() (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessionVersion++
	if err := c.persistLocked(); err != nil {
		c.sessionVersion--
		return 0, err
	}
	return c.sessionVersion, nil
}

// SetSessionVersionLocked sets the session version to an exact value and
// persists it (backup import sets max(current, backup)+1 so neither
// pre-restore nor backup-resurrected sessions survive). The caller must
// hold LockWrites.
func (c *Config) SetSessionVersionLocked(v int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	prev := c.sessionVersion
	c.sessionVersion = v
	if err := c.persistLocked(); err != nil {
		c.sessionVersion = prev
		return err
	}
	return nil
}

// TOTPSecret returns the decrypted TOTP secret, or "" when 2FA is disabled.
func (c *Config) TOTPSecret() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.totpSecret
}

// SetTOTPSecret stores (encrypted) or clears ("") the TOTP secret,
// resetting the replay counter.
func (c *Config) SetTOTPSecret(secret string) error {
	return c.SetTOTPSecretWithCounter(secret, 0)
}

// SetTOTPSecretWithCounter stores the TOTP secret with the counter of the
// code that proved enrollment, so that code cannot be replayed at login.
func (c *Config) SetTOTPSecretWithCounter(secret string, counter int64) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	prevSecret, prevCounter := c.totpSecret, c.totpLastCounter
	c.totpSecret = secret
	c.totpLastCounter = counter
	if err := c.persistLocked(); err != nil {
		c.totpSecret, c.totpLastCounter = prevSecret, prevCounter
		return err
	}
	return nil
}

// EnableTOTP atomically checks 2FA is still disabled, stores the secret
// with its enrollment counter, and bumps the session version — all in
// one persist, so enrolling revokes every other session and two racing
// enrollments cannot both win. Returns the new session version.
func (c *Config) EnableTOTP(secret string, counter int64) (int64, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.totpSecret != "" {
		return c.sessionVersion, ErrTOTPAlreadyEnabled
	}
	prevCounter, prevSV := c.totpLastCounter, c.sessionVersion
	c.totpSecret = secret
	c.totpLastCounter = counter
	c.sessionVersion++
	if err := c.persistLocked(); err != nil {
		c.totpSecret, c.totpLastCounter, c.sessionVersion = "", prevCounter, prevSV
		return prevSV, err
	}
	return c.sessionVersion, nil
}

// DisableTOTP atomically checks 2FA is still enabled, clears it, and
// bumps the session version in one persist. Returns the new version.
func (c *Config) DisableTOTP() (int64, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.totpSecret == "" {
		return c.sessionVersion, ErrTOTPNotEnabled
	}
	prevSecret, prevCounter, prevSV := c.totpSecret, c.totpLastCounter, c.sessionVersion
	c.totpSecret = ""
	c.totpLastCounter = 0
	c.sessionVersion++
	if err := c.persistLocked(); err != nil {
		c.totpSecret, c.totpLastCounter, c.sessionVersion = prevSecret, prevCounter, prevSV
		return prevSV, err
	}
	return c.sessionVersion, nil
}

// ConsumeTOTPCounter records a successfully verified TOTP counter and
// reports whether it was fresh. A counter at or below the last accepted
// one is a replay and is rejected. The update is persisted before
// returning true, so a restart cannot reopen the replay window.
func (c *Config) ConsumeTOTPCounter(counter int64) bool {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.totpSecret == "" || counter <= c.totpLastCounter {
		return false
	}
	prev := c.totpLastCounter
	c.totpLastCounter = counter
	if err := c.persistLocked(); err != nil {
		c.totpLastCounter = prev
		return false
	}
	return true
}

// ReloadFromDisk re-reads oauth_config.json after an external replacement
// (backup import). Values from the file win; environment overrides still
// apply inside loadConfigFile.
func (c *Config) ReloadFromDisk() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.ReloadFromDiskLocked()
}

// ReloadFromDiskLocked is ReloadFromDisk for a caller already holding
// LockWrites. The new configuration is loaded into a fresh struct and
// swapped in only after it parses and its secrets are ensured, so a
// failed reload leaves the live configuration completely untouched
// instead of half-reset.
func (c *Config) ReloadFromDiskLocked() error {
	fresh := &Config{
		mu:             c.mu,
		writeMu:        c.writeMu,
		secretKey:      "SUPER_SECRET_SECURITY_KEY_CHANGE_ME",
		rootFolderID:   "YOUR_SHARED_ROOT_FOLDER_ID_HERE",
		adminUsername:  "admin",
		maxUploadBytes: c.maxUploadBytes,
		uploadTmpDir:   c.uploadTmpDir,
		credentialsDir: c.credentialsDir,
		staticDir:      c.staticDir,
		baseDir:        c.baseDir,
		path:           c.path,
		port:           c.port,
		bindAddr:       c.bindAddr,
		appDomain:      c.appDomain,
		apiHost:        c.apiHost,
	}
	if err := fresh.loadConfigFile(); err != nil {
		return err
	}
	if err := fresh.ensureSecrets(); err != nil {
		return err
	}
	c.mu.Lock()
	*c = *fresh
	c.mu.Unlock()
	return nil
}
