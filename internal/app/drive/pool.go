// Package drive implements the Google Drive account pool of the original Node version:
// initDrivePool (170-234), pool refresh throttle (239-249), getPrimaryClient
// (455-463) plus the quota/lookup helpers, with parallelism + TTL caching
// improvements noted inline.
package drive

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"xarchive/internal/app/config"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const (
	// Mirror the original Node version ANCESTRY_TTL_MS etc.
	ancestryTTL      = 10 * time.Minute
	ancestryMaxDepth = 25
	ancestryMaxSize  = 5000
	// Improvements: metadata + quota caches (not in the original Node version).
	metaTTL     = 2 * time.Minute
	metaMaxSize = 10000
	quotaTTL    = 60 * time.Second
	// Mirror the original Node version POOL_REFRESH_COOLDOWN_MS.
	refreshCooldown = time.Minute
	// Improvement: parallel scans are capped at this many accounts at once.
	parallelScanLimit = 8
)

// Sentinel errors mirroring the thrown error messages in the original Node version.
var (
	ErrNoAccounts  = fmt.Errorf("No Google Drive account is connected. Connect one in the admin panel.")
	ErrPoolEmpty   = fmt.Errorf("The storage pool is empty. Connect a Google Drive account first.")
	ErrStorageFull = fmt.Errorf("All storage is full or unreachable.")
)

// TokenRecord is one OAuth2 account entry of oauth_tokens.json.
type TokenRecord struct {
	Token        string   `json:"token"`
	RefreshToken string   `json:"refresh_token"`
	TokenURI     string   `json:"token_uri"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	Scopes       []string `json:"scopes"`
}

// AccountQuota mirrors the JSON returned by /api/storage/status.
type AccountQuota struct {
	Email       string `json:"email"`
	Limit       int64  `json:"limit"`
	Usage       int64  `json:"usage"`
	Free        int64  `json:"free"`
	ActualLimit int64  `json:"actual_limit"`
	Cap         *int64 `json:"cap"`
	Removable   bool   `json:"removable"`
	// Health is "ok", "reconnect_required" (dead OAuth grant) or "error"
	// (quota probe failed for another reason). HealthMessage explains
	// non-ok states for the panel.
	Health        string `json:"health"`
	HealthMessage string `json:"health_message,omitempty"`
}

// Account health states surfaced to the panel.
const (
	HealthOK                = "ok"
	HealthReconnectRequired = "reconnect_required"
	HealthError             = "error"
)

type accountHealth struct {
	status  string
	message string
}

type ancestryEntry struct {
	allowed bool
	expires time.Time
}

type metaEntry struct {
	parents []string
	expires time.Time
}

type quotaEntry struct {
	val     AccountQuota
	expires time.Time
}

// Pool holds all connected Drive clients (service accounts + OAuth2 users).
type Pool struct {
	cfg *config.Config

	mu       sync.RWMutex
	clients  map[string]*gdrive.Service
	emails   []string // insertion order, primary account stays untouched
	oauthSet map[string]bool

	refreshMu   sync.Mutex
	lastRefresh time.Time

	ancestryMu sync.Mutex
	ancestry   map[string]ancestryEntry

	metaMu sync.Mutex
	meta   map[string]metaEntry

	quotaMu  sync.Mutex
	quota    map[string]quotaEntry
	reserved map[string]int64 // bytes promised to in-flight uploads, per account

	tokenMu sync.Mutex // serializes oauth_tokens.json mutations

	healthMu sync.Mutex
	health   map[string]accountHealth // last known per-account health
}

// NewPool creates an empty pool.
func NewPool(cfg *config.Config) *Pool {
	return &Pool{
		cfg:      cfg,
		clients:  map[string]*gdrive.Service{},
		oauthSet: map[string]bool{},
		ancestry: map[string]ancestryEntry{},
		meta:     map[string]metaEntry{},
		quota:    map[string]quotaEntry{},
		reserved: map[string]int64{},
		health:   map[string]accountHealth{},
	}
}

// Load (re)reads credentials/, mirroring initDrivePool(). It swaps the whole
// snapshot atomically so in-flight handlers keep using the previous clients.
func (p *Pool) Load(ctx context.Context) error {
	dir := p.cfg.CredentialsDir()
	clients := map[string]*gdrive.Service{}
	var emails []string
	oauthSet := map[string]bool{}

	if entries, err := os.ReadDir(dir); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".json") || name == "oauth_tokens.json" {
				continue
			}
			svc, email := p.loadServiceAccount(ctx, filepath.Join(dir, name))
			if svc != nil {
				if _, dup := clients[email]; !dup {
					emails = append(emails, email)
				}
				clients[email] = svc
			}
		}
	} else if !os.IsNotExist(err) {
		log.Printf("Failed to read the credentials directory: %v", err)
	}

	tokens := p.ReadTokens()
	tokenEmails := make([]string, 0, len(tokens))
	for email := range tokens {
		tokenEmails = append(tokenEmails, email)
	}
	sort.Strings(tokenEmails)
	for _, email := range tokenEmails {
		svc := p.loadOAuthClient(ctx, email, tokens[email])
		if svc != nil {
			if _, dup := clients[email]; !dup {
				emails = append(emails, email)
			}
			clients[email] = svc
			oauthSet[email] = true
		}
	}

	p.mu.Lock()
	p.clients = clients
	p.emails = emails
	p.oauthSet = oauthSet
	p.mu.Unlock()
	// Fresh clients (e.g. after a reconnect) get a clean health slate; the
	// next quota probe re-marks any account that is still dead.
	p.healthMu.Lock()
	p.health = map[string]accountHealth{}
	p.healthMu.Unlock()
	// Account set changed (connect/reconnect/remove): cached quotas,
	// ancestry verdicts and lookups may reference dead or removed clients.
	p.ClearCaches()

	// Migrate a legacy plaintext token store in place (no-op once encrypted).
	if err := p.EnsureTokensEncrypted(); err != nil {
		logErr("Failed to encrypt OAuth tokens:", err)
	}
	return nil
}

// loadServiceAccount loads one service account JSON; nil on skip/failure.
func (p *Pool) loadServiceAccount(ctx context.Context, path string) (*gdrive.Service, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Printf("Failed to load the service account from %s: %v", filepath.Base(path), err)
		return nil, ""
	}
	var creds struct {
		Type        string `json:"type"`
		PrivateKey  string `json:"private_key"`
		ClientEmail string `json:"client_email"`
	}
	if err := json.Unmarshal(data, &creds); err != nil {
		log.Printf("Failed to load the service account from %s: %v", filepath.Base(path), err)
		return nil, ""
	}
	if creds.Type != "service_account" {
		return nil, ""
	}
	if creds.PrivateKey == "" || strings.Contains(creds.PrivateKey, "YOUR_PRIVATE_KEY") {
		log.Printf("Skipping template/empty service account: %s", creds.ClientEmail)
		return nil, ""
	}
	googleCreds, err := google.CredentialsFromJSON(ctx, data, gdrive.DriveScope)
	if err != nil {
		log.Printf("Failed to build an auth client from the service account: %v", err)
		return nil, ""
	}
	svc, err := gdrive.NewService(ctx, option.WithTokenSource(googleCreds.TokenSource))
	if err != nil {
		log.Printf("Failed to build an auth client from the service account: %v", err)
		return nil, ""
	}
	log.Printf("Loaded service account: %s", creds.ClientEmail)
	return svc, creds.ClientEmail
}

// loadOAuthClient builds an auto-refreshing OAuth2 Drive client (parity with
// oauth2Client.setCredentials({refresh_token, access_token})).
func (p *Pool) loadOAuthClient(ctx context.Context, email string, rec TokenRecord) *gdrive.Service {
	clientID := rec.ClientID
	if clientID == "" {
		clientID = p.cfg.ClientID()
	}
	clientSecret := rec.ClientSecret
	if clientSecret == "" {
		clientSecret = p.cfg.ClientSecret()
	}
	conf := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     google.Endpoint,
	}
	// Seed the source with the refresh token only: a stored access token has
	// no expiry metadata, so oauth2 would treat it as never-expiring and hit
	// Drive with a dead token (Node auto-refreshes on 401; we refresh
	// proactively and then cache until expiry).
	tok := &oauth2.Token{RefreshToken: rec.RefreshToken}
	if rec.RefreshToken == "" && rec.Token != "" {
		// Degenerate store entry: best-effort with the bare access token.
		tok.AccessToken = rec.Token
	}
	svc, err := gdrive.NewService(ctx, option.WithTokenSource(conf.TokenSource(ctx, tok)))
	if err != nil {
		log.Printf("Failed to load OAuth2 account %s: %v", email, err)
		return nil
	}
	log.Printf("Loaded OAuth2 account: %s", email)
	return svc
}
