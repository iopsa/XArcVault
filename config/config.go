// Package config mirrors the config loading from server.js (lines 15-133).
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

	"xarchive/crypto"
)

var instance Config
var once sync.Once

// Config holds the entire runtime configuration, mirroring server.js state.
// Fields mutable through the admin settings panel are guarded by mu; the
// mutex is a pointer so the one-time `instance = *cfg` copy stays vet-clean.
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
	primaryDownloadAccount string
	accountStorageCapBytes int64
	capConfigured          bool
	maxUploadBytes         int64
	uploadTmpDir           string
	credentialsDir         string
	staticDir              string
	staticAdminDir         string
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

// Load reads oauth_config.json and env vars, mirroring server.js loadAppConfig().
func Load(cfgPath string) (*Config, error) {
	once.Do(func() {
		cfg := &Config{
			mu:                &sync.RWMutex{},
			secretKey:         "SUPER_SECRET_SECURITY_KEY_CHANGE_ME",
			rootFolderID:      "YOUR_SHARED_ROOT_FOLDER_ID_HERE",
			adminPasswordHash: "",
			adminUsername:     "admin",
			maxUploadBytes:    16 * 1024 * 1024 * 1024, // 16 GiB, the server.js default
			uploadTmpDir:      "/tmp",
			port:              defaultString(os.Getenv("PORT"), "3098"),
			bindAddr:          defaultString(os.Getenv("BIND_ADDR"), "127.0.0.1"),
			appDomain:         defaultString(os.Getenv("APP_DOMAIN"), "example.com"),
		}

		cfg.apiHost = "api." + cfg.appDomain
		if env := os.Getenv("ADMIN_DOMAIN_ONLY"); env != "" {
			cfg.adminDomainOnly = parseBoolLoose(env)
		}

		cfg.path, _ = filepath.Abs(cfgPath)
		// BaseDir mirrors server.js __dirname: static/, static_admin/ and the
		// default credentials/ live next to the running app. In Go they live
		// next to the binary (or $BASE_DIR), not next to the config file.
		cfg.baseDir = os.Getenv("BASE_DIR")
		if cfg.baseDir == "" {
			if exe, eerr := os.Executable(); eerr == nil {
				exeDir := filepath.Dir(exe)
				if _, serr := os.Stat(filepath.Join(exeDir, "static")); serr == nil {
					cfg.baseDir = exeDir
				} else if _, serr2 := os.Stat(filepath.Join(exeDir, "static_admin")); serr2 == nil {
					cfg.baseDir = exeDir
				} else {
					cwd, _ := os.Getwd()
					cfg.baseDir = cwd
				}
			} else {
				cwd, _ := os.Getwd()
				cfg.baseDir = cwd
			}
		}
		cfg.staticDir = filepath.Join(cfg.baseDir, "static")
		cfg.staticAdminDir = filepath.Join(cfg.baseDir, "static_admin")
		cfg.credentialsDir = os.Getenv("CREDENTIALS_DIR")
		if cfg.credentialsDir == "" {
			cfg.credentialsDir = filepath.Join(cfg.baseDir, "credentials")
		}

		cfg.loadConfigFile()
		_ = cfg.ensureSecrets()
		instance = *cfg
	})
	return &instance, nil
}

func (c *Config) loadConfigFile() {
	data, err := os.ReadFile(c.path)
	if err != nil {
		// server.js: missing file is not fatal (config stays at defaults);
		// only a parse failure is logged as an error.
		if !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "Gagal memuat oauth_config.json: %v\n", err)
		}
		return
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		fmt.Fprintf(os.Stderr, "Gagal memuat oauth_config.json: %v\n", err)
		return
	}

	getStr := func(key string) string {
		if v, ok := raw[key].(string); ok {
			return v
		}
		return ""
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

	c.clientID = getStr("client_id")
	c.clientSecret = getStr("client_secret")
	// Key for encrypting OAuth tokens at rest (drive/tokens.go). Derived from
	// this value; rotating it makes stored tokens undecryptable.
	c.tokenKey = getStr("token_encryption_key")
	if env := os.Getenv("TOKEN_ENCRYPTION_KEY"); env != "" {
		c.tokenKey = env
	}
	c.redirectURI = getStr("redirect_uri")
	c.secretKey = getStr("secret_key")
	// client_secret is stored encrypted at rest (AES-256-GCM, same key as the
	// token store). Legacy plaintext is readable as-is and re-encrypted on the
	// next write, so an existing install migrates itself in place.
	if c.clientSecret != "" {
		aead, aerr := crypto.NewSecretAEAD(c.secretKeyForEncryption())
		if aerr != nil {
			fmt.Fprintf(os.Stderr, "Gagal menyiapkan enkripsi client_secret: %v\n", aerr)
		} else if strings.HasPrefix(c.clientSecret, crypto.EncPrefix) {
			dec, derr := crypto.DecryptSecret(aead, c.clientSecret)
			if derr != nil {
				fmt.Fprintf(os.Stderr, "Gagal mendekripsi client_secret (kunci enkripsi tidak cocok): %v\n", derr)
				c.clientSecret = ""
			} else {
				c.clientSecret = dec
			}
		}
	}
	c.adminPasswordHash = getStr("admin_password_hash")
	c.adminUsername = getStr("admin_username")
	c.rootFolderID = getStr("root_folder_id")
	c.primaryDownloadAccount = getStr("primary_download_account")

	// admin_domain_only: localhost/IP access to the admin panel is allowed by
	// default; when true, only hosts under APP_DOMAIN can open it.
	switch v := raw["admin_domain_only"].(type) {
	case bool:
		c.adminDomainOnly = v
	case string:
		c.adminDomainOnly = parseBoolLoose(v)
	}

	// Cap storage per-akun: env menang atas config; 0 = tanpa batas.
	// Default (tidak configured di env atau config): 13 GiB — mirip server.js.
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

	// MAX_UPLOAD_BYTES: server.js memakai `parseInt(env) || 16GiB`, jadi env 0
	// jatuh ke default. 0 bukan "tanpa batas" di mari untuk parity.
	if v := os.Getenv("MAX_UPLOAD_BYTES"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			c.maxUploadBytes = n
		}
	}
	c.uploadTmpDir = defaultString(os.Getenv("UPLOAD_TMP_DIR"), "/tmp")

	// Backend URL is optional: empty means the frontend uses its own origin,
	// so a separate API host (nginx proxy) is only needed when you want one.
	c.backendURL = getStr("backend_url")
	if env := os.Getenv("BACKEND_URL"); env != "" {
		c.backendURL = env
	}

	c.authURL = getStr("auth_url")
	if env := os.Getenv("AUTH_URL"); env != "" {
		c.authURL = env
	}

	fmt.Printf("Konfigurasi dimuat. Root Folder ID: %s\n", c.rootFolderID)
	if c.accountStorageCapBytes > 0 {
		fmt.Printf("Batas penyimpanan per akun aktif: %s (akun berhenti dipilih untuk upload setelah mencapai batas ini).\n", formatBytes(c.accountStorageCapBytes))
	} else {
		fmt.Println("Batas penyimpanan per akun: nonaktif (memakai kuota asli tiap akun).")
	}
}

// ensureSecrets writes a fresh SECRET_KEY and TOKEN_ENCRYPTION_KEY to
// oauth_config.json when either is missing (same survive-restart semantics as
// server.js lines 105-122). Atomic via temp-file rename, file stays 0600.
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
		fmt.Println("SECRET_KEY baru berhasil dibuat secara otomatis demi keamanan token JWT.")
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

// formatBytes mirrors server.js formatBytesServer (binary units, 1 decimal).
func formatBytes(n int64) string {
	if n <= 0 {
		return "tanpa batas"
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
func (c *Config) StaticAdminDir() string { return c.staticAdminDir }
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
			return fmt.Errorf("gagal membaca oauth_config.json yang ada: %w", uerr)
		}
		// Best-effort backup of the pre-change file.
		_ = os.WriteFile(c.path+".bak", data, 0o600)
	case os.IsNotExist(err):
		// Fresh file: keep the auto-generated secret key round-tripping.
		if _, ok := raw["secret_key"]; !ok {
			raw["secret_key"] = c.secretKey
		}
	default:
		return fmt.Errorf("gagal membaca oauth_config.json: %w", err)
	}

	encSecret, err := c.encryptedSecretLocked(c.clientSecret)
	if err != nil {
		return fmt.Errorf("gagal mengenkripsi client_secret: %w", err)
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
