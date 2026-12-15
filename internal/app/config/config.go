// Package config mirrors the config loading from the original Node version (lines 15-133).
package config

import (
	"crypto/rand"
	"encoding/json"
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

// Load reads oauth_config.json and env vars. It fails fast: a corrupt or
// unreadable config file, an undecryptable client_secret, or secrets that
// cannot be persisted are startup errors, never silent fallbacks — running
// with ephemeral keys would make stored OAuth tokens unreadable after the
// next restart. A missing config file is fine (fresh install); defaults and
// environment variables apply, and ensureSecrets creates the file.
func Load(cfgPath string) (*Config, error) {
	cfg := &Config{
		mu:             &sync.RWMutex{},
		secretKey:      "SUPER_SECRET_SECURITY_KEY_CHANGE_ME",
		rootFolderID:   "YOUR_SHARED_ROOT_FOLDER_ID_HERE",
		adminUsername:  "admin",
		maxUploadBytes: 16 * 1024 * 1024 * 1024,
		uploadTmpDir:   "/tmp",
		port:           defaultString(os.Getenv("PORT"), "3098"),
		bindAddr:       defaultString(os.Getenv("BIND_ADDR"), "127.0.0.1"),
		appDomain:      defaultString(os.Getenv("APP_DOMAIN"), "example.com"),
	}
	cfg.apiHost = "api." + cfg.appDomain
	if env := os.Getenv("ADMIN_DOMAIN_ONLY"); env != "" {
		cfg.adminDomainOnly = parseBoolLoose(env)
	}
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
	if err := cfg.ensureSecrets(); err != nil {
		return nil, fmt.Errorf("persisting generated secrets to %s: %w", cfg.path, err)
	}
	return cfg, nil
}

func (c *Config) loadConfigFile() error {
	raw := map[string]interface{}{}
	data, err := os.ReadFile(c.path)
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &raw); err != nil {
			return fmt.Errorf("parsing %s: %w", c.path, err)
		}
	case os.IsNotExist(err):
		// Fresh install: defaults + environment apply; ensureSecrets
		// creates the file with generated keys.
	default:
		return fmt.Errorf("reading %s: %w", c.path, err)
	}

	setStr := func(dst *string, key string) {
		if v, ok := raw[key].(string); ok {
			*dst = v
		}
	}

	getInt64 := func(key string) (int64, bool) {
		switch v := raw[key].(type) {
		case float64:
			return int64(v), true
		case string:
			n, _ := strconv.ParseInt(v, 10, 64)
			return n, true
		}
		return 0, false
	}

	// strictInt64 parses security counters (session_version,
	// totp_last_counter). A corrupt value is a startup error, never a
	// silent 0 that would resurrect revoked sessions or replayed codes.
	strictInt64 := func(key string) (int64, bool, error) {
		v, present := raw[key]
		if !present {
			return 0, false, nil
		}
		switch n := v.(type) {
		case float64:
			if n < 0 || n != float64(int64(n)) {
				return 0, true, fmt.Errorf("%s must be a non-negative integer", key)
			}
			return int64(n), true, nil
		case string:
			parsed, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
			if err != nil || parsed < 0 {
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
	if env := os.Getenv("TOKEN_ENCRYPTION_KEY"); env != "" {
		c.tokenKey = env
	}
	setStr(&c.redirectURI, "redirect_uri")
	setStr(&c.secretKey, "secret_key")
	// client_secret is stored encrypted at rest (AES-256-GCM, same key as the
	// token store). Legacy plaintext is readable as-is and re-encrypted on the
	// next write, so an existing install migrates itself in place.
	// An encrypted client_secret that cannot be opened means the encryption
	// key does not match the stored data: fail fast instead of silently
	// dropping the credential. Plaintext values are left for ensureSecrets
	// to migrate once keys exist.
	if strings.HasPrefix(c.clientSecret, crypto.EncPrefix) {
		aead, aerr := crypto.NewSecretAEAD(c.secretKeyForEncryption())
		if aerr != nil {
			return fmt.Errorf("preparing client_secret decryption: %w", aerr)
		}
		dec, derr := crypto.DecryptSecret(aead, c.clientSecret)
		if derr != nil {
			return fmt.Errorf("decrypting client_secret (encryption key mismatch?): %w", derr)
		}
		c.clientSecret = dec
	}
	setStr(&c.adminPasswordHash, "admin_password_hash")
	setStr(&c.adminUsername, "admin_username")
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
	// TOTP secret is stored encrypted at rest like client_secret. Removing
	// the totp_secret key from oauth_config.json disables 2FA (documented
	// manual recovery path for a lost authenticator).
	setStr(&c.totpSecret, "totp_secret")
	if strings.HasPrefix(c.totpSecret, crypto.EncPrefix) {
		aead, aerr := crypto.NewSecretAEAD(c.secretKeyForEncryption())
		if aerr != nil {
			return fmt.Errorf("preparing totp_secret decryption: %w", aerr)
		}
		dec, derr := crypto.DecryptSecret(aead, c.totpSecret)
		if derr != nil {
			return fmt.Errorf("decrypting totp_secret (encryption key mismatch?): %w", derr)
		}
		c.totpSecret = dec
	}
	setStr(&c.rootFolderID, "root_folder_id")
	setStr(&c.primaryDownloadAccount, "primary_download_account")

	// admin_domain_only: localhost/IP access to the admin panel is allowed by
	// default; when true, only hosts under APP_DOMAIN can open it.
	switch v := raw["admin_domain_only"].(type) {
	case bool:
		c.adminDomainOnly = v
	case string:
		c.adminDomainOnly = parseBoolLoose(v)
	}

	// Cap storage per-akun: env menang atas config; 0 = unlimited.
	// Default (tidak configured di env atau config): 13 GiB — mirip the original Node version.
	if v, ok := getInt64("account_storage_cap_bytes"); ok {
		if v >= 0 {
			c.accountStorageCapBytes = v
			c.capConfigured = true
		}
	}
	if env := os.Getenv("ACCOUNT_STORAGE_CAP_BYTES"); env != "" {
		if n, err := strconv.ParseInt(env, 10, 64); err == nil && n >= 0 {
			c.accountStorageCapBytes = n
			c.capConfigured = true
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
	setStr(&c.backendURL, "backend_url")
	if env := os.Getenv("BACKEND_URL"); env != "" {
		c.backendURL = env
	}

	setStr(&c.authURL, "auth_url")
	if env := os.Getenv("AUTH_URL"); env != "" {
		c.authURL = env
	}

	fmt.Printf("Konfigurasi dimuat. Root Folder ID: %s\n", c.rootFolderID)
	if c.accountStorageCapBytes > 0 {
		fmt.Printf("Per-account storage cap active: %s (accounts stop being picked for uploads at this cap).\n", formatBytes(c.accountStorageCapBytes))
	} else {
		fmt.Println("Per-account storage cap: off (using each account's real quota).")
	}
	return nil
}

// ensureSecrets writes a fresh SECRET_KEY and TOKEN_ENCRYPTION_KEY to
// oauth_config.json when either is missing (same survive-restart semantics as
// the original Node version lines 105-122). Atomic via temp-file rename, file stays 0600.
// The token key encrypts the OAuth tokens in oauth_tokens.json; losing it
// makes those tokens undecryptable, so it is persisted alongside secret_key.
func (c *Config) ensureSecrets() error {
	secretOK := c.secretKey != "" && c.secretKey != "SUPER_SECRET_SECURITY_KEY_CHANGE_ME"
	tokenOK := c.tokenKey != ""
	if !secretOK {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return fmt.Errorf("gagal membuat secret key: %w", err)
		}
		c.secretKey = fmt.Sprintf("%x", b)
	}
	if !tokenOK {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return fmt.Errorf("gagal membuat token encryption key: %w", err)
		}
		c.tokenKey = fmt.Sprintf("%x", b)
	}

	raw := map[string]interface{}{}
	data, err := os.ReadFile(c.path)
	switch {
	case err == nil:
		if uerr := json.Unmarshal(data, &raw); uerr != nil {
			return uerr
		}
	case os.IsNotExist(err):
		// Fresh install: create the file with both keys.
	default:
		return err
	}

	changed := false
	if !secretOK {
		raw["secret_key"] = c.secretKey
		changed = true
	}
	if !tokenOK {
		raw["token_encryption_key"] = c.tokenKey
		changed = true
	}
	// Migrate a legacy plaintext client_secret to encrypted at rest.
	if c.clientSecret != "" && !strings.HasPrefix(c.clientSecret, crypto.EncPrefix) {
		aead, aerr := crypto.NewSecretAEAD(c.secretKeyForEncryption())
		if aerr != nil {
			return aerr
		}
		enc, eerr := crypto.EncryptSecret(aead, c.clientSecret)
		if eerr != nil {
			return eerr
		}
		raw["client_secret"] = enc
		changed = true
	}
	// Same migration for a legacy plaintext TOTP secret.
	if c.totpSecret != "" && !strings.HasPrefix(c.totpSecret, crypto.EncPrefix) {
		aead, aerr := crypto.NewSecretAEAD(c.secretKeyForEncryption())
		if aerr != nil {
			return aerr
		}
		enc, eerr := crypto.EncryptSecret(aead, c.totpSecret)
		if eerr != nil {
			return eerr
		}
		raw["totp_secret"] = enc
		changed = true
	}
	if !changed {
		return nil
	}

	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	tmp := c.path + ".tmp-" + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, c.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if !secretOK || !tokenOK {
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

// ApplySettings swaps in new values and persists them to oauth_config.json.
// The values are live immediately (no restart); if the file write fails the
// in-memory state is reverted so the file stays authoritative.
func (c *Config) ApplySettings(s Settings) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	prev := Settings{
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

	if err := c.persistLocked(); err != nil {
		c.rootFolderID = prev.RootFolderID
		c.primaryDownloadAccount = prev.PrimaryDownloadAccount
		c.accountStorageCapBytes = prev.AccountStorageCapBytes
		c.adminUsername = prev.AdminUsername
		c.adminPasswordHash = prev.AdminPasswordHash
		c.adminDomainOnly = prev.AdminDomainOnly
		c.clientID = prev.ClientID
		c.clientSecret = prev.ClientSecret
		c.redirectURI = prev.RedirectURI
		c.backendURL = prev.BackendURL
		c.authURL = prev.AuthURL
		return err
	}
	return nil
}

// persistLocked writes the current settings into oauth_config.json, keeping
// keys unknown to Go (e.g. public_share) and secret_key intact, leaving a
// .bak copy of the previous file, and swapping atomically via rename.
// Must be called with c.mu held.
func (c *Config) persistLocked() error {
	raw := map[string]interface{}{}
	data, err := os.ReadFile(c.path)
	switch {
	case err == nil:
		if uerr := json.Unmarshal(data, &raw); uerr != nil {
			return fmt.Errorf("reading the existing oauth_config.json: %w", uerr)
		}
		// Best-effort backup of the pre-change file.
		_ = os.WriteFile(c.path+".bak", data, 0o600)
	case os.IsNotExist(err):
		// Fresh file: keep the auto-generated secret key round-tripping.
		if _, ok := raw["secret_key"]; !ok {
			raw["secret_key"] = c.secretKey
		}
	default:
		return fmt.Errorf("reading oauth_config.json: %w", err)
	}

	encSecret, err := c.encryptedSecretLocked(c.clientSecret)
	if err != nil {
		return fmt.Errorf("encrypting client_secret: %w", err)
	}
	raw["root_folder_id"] = c.rootFolderID
	raw["primary_download_account"] = c.primaryDownloadAccount
	raw["account_storage_cap_bytes"] = c.accountStorageCapBytes
	raw["admin_username"] = c.adminUsername
	raw["admin_password_hash"] = c.adminPasswordHash
	raw["admin_domain_only"] = c.adminDomainOnly
	raw["client_id"] = c.clientID
	raw["client_secret"] = encSecret
	raw["redirect_uri"] = c.redirectURI
	raw["backend_url"] = c.backendURL
	raw["auth_url"] = c.authURL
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
	if c.tokenKey != "" {
		raw["token_encryption_key"] = c.tokenKey
	}

	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	tmp := c.path + ".tmp-" + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, c.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// encryptedSecretLocked seals a secret for storage. Values that are already
// encrypted or empty are returned unchanged. Must be called with c.mu held.
func (c *Config) encryptedSecretLocked(plain string) (string, error) {
	if plain == "" || strings.HasPrefix(plain, crypto.EncPrefix) {
		return plain, nil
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
// all admin sessions (cookie and Bearer alike). Reverts on write failure.
func (c *Config) BumpSessionVersion() (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessionVersion++
	if err := c.persistLocked(); err != nil {
		c.sessionVersion--
		return 0, err
	}
	return c.sessionVersion, nil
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

// ConsumeTOTPCounter records a successfully verified TOTP counter and
// reports whether it was fresh. A counter at or below the last accepted
// one is a replay and is rejected. The update is persisted before
// returning true, so a restart cannot reopen the replay window.
func (c *Config) ConsumeTOTPCounter(counter int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if counter <= c.totpLastCounter {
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
	c.mu.Lock()
	defer c.mu.Unlock()
	// Reset file-backed fields so keys absent from the new file do not keep
	// stale values from the previous configuration.
	c.secretKey = "SUPER_SECRET_SECURITY_KEY_CHANGE_ME"
	c.tokenKey = ""
	c.rootFolderID = "YOUR_SHARED_ROOT_FOLDER_ID_HERE"
	c.clientID, c.clientSecret, c.redirectURI = "", "", ""
	c.adminPasswordHash, c.primaryDownloadAccount = "", ""
	c.adminUsername = "admin"
	c.sessionVersion, c.totpSecret, c.totpLastCounter = 0, "", 0
	c.accountStorageCapBytes, c.capConfigured = 0, false
	c.adminDomainOnly = false
	if env := os.Getenv("ADMIN_DOMAIN_ONLY"); env != "" {
		c.adminDomainOnly = parseBoolLoose(env)
	}
	c.backendURL, c.authURL = "", ""
	if err := c.loadConfigFile(); err != nil {
		return err
	}
	return c.ensureSecrets()
}
