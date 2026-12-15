package handlers

import (
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/crypto"
	"xarchive/internal/app/drive"
)

// settingsResponse is the GET /api/admin/settings payload. Secrets (the bcrypt
// hash and the OAuth client secret) are never returned — only a boolean so
// the form can hint whether a secret is already stored.
type settingsResponse struct {
	RootFolderID           string `json:"root_folder_id"`
	PrimaryDownloadAccount string `json:"primary_download_account"`
	AccountStorageCapBytes int64  `json:"account_storage_cap_bytes"`
	AdminUsername          string `json:"admin_username"`
	AdminDomainOnly        bool   `json:"admin_domain_only"`
	ClientID               string `json:"client_id"`
	ClientSecretSet        bool   `json:"client_secret_set"`
	RedirectURI            string `json:"redirect_uri"`
	BackendURL             string `json:"backend_url"`
	AuthURL                string `json:"auth_url"`
	TOTPEnabled            bool   `json:"totp_enabled"`
	// EnvLocked lists settings overridden by environment variables;
	// panel edits to them neither take effect nor persist.
	EnvLocked []string `json:"env_locked,omitempty"`
}

// GetSettings mirrors GET /api/admin/settings (Bearer auth at the route).
func GetSettings(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := cfg.SettingsSnapshot()
		writeJSON(w, http.StatusOK, settingsResponse{
			RootFolderID:           s.RootFolderID,
			PrimaryDownloadAccount: s.PrimaryDownloadAccount,
			AccountStorageCapBytes: s.AccountStorageCapBytes,
			AdminUsername:          s.AdminUsername,
			AdminDomainOnly:        s.AdminDomainOnly,
			ClientID:               s.ClientID,
			ClientSecretSet:        s.ClientSecret != "",
			RedirectURI:            s.RedirectURI,
			BackendURL:             s.BackendURL,
			AuthURL:                s.AuthURL,
			TOTPEnabled:            cfg.TOTPSecret() != "",
			EnvLocked:              cfg.EnvLockedKeys(),
		})
	})
}

// UpdateSettings mirrors POST /api/admin/settings: validates the submitted
// form, applies the values in-memory (immediately live) and persists them to
// oauth_config.json. Empty admin_password / client_secret keep the stored
// values; a root folder change also flushes every Drive pool cache.
// Changing the admin password or any OAuth credential field requires
// step-up proof (step_up_password / step_up_totp fields or X-Step-Up-*
// headers; see login.go). The apply is compare-and-swap against the
// snapshot the edit was based on: a concurrent settings change yields
// 409 instead of a silent lost update. Credential changes bump the
// session version in the same single persist.
func UpdateSettings(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}

		root := strings.TrimSpace(body["root_folder_id"])
		if root == "" || root == rootPlaceholder || !isValidDriveID(root) {
			writeErr(w, http.StatusBadRequest, "A valid root folder ID is required.")
			return
		}

		primary := strings.ToLower(strings.TrimSpace(body["primary_download_account"]))
		if primary != "" && !emailRe.MatchString(primary) {
			writeErr(w, http.StatusBadRequest, "Primary download account must be a valid email address.")
			return
		}

		capRaw := strings.TrimSpace(body["account_storage_cap_gib"])
		if capRaw == "" {
			writeErr(w, http.StatusBadRequest, "Account storage cap (GiB) is required.")
			return
		}
		gib, err := strconv.ParseFloat(capRaw, 64)
		if err != nil || math.IsNaN(gib) || gib < 0 || gib > 1024*1024 {
			writeErr(w, http.StatusBadRequest, "Account storage cap must be a number between 0 and 1048576 GiB.")
			return
		}
		capBytes := int64(math.Round(gib * 1073741824))

		username := strings.TrimSpace(body["admin_username"])
		if username == "" || len(username) > 64 || strings.ContainsAny(username, " \t\r\n") {
			writeErr(w, http.StatusBadRequest, "Admin username must be 1-64 characters without spaces.")
			return
		}

		password := body["admin_password"]
		if password != "" && len(password) < 8 {
			writeErr(w, http.StatusBadRequest, "Admin password must be at least 8 characters.")
			return
		}
		if len(password) > 72 {
			writeErr(w, http.StatusBadRequest, "Admin password must be at most 72 characters.")
			return
		}

		clientID := strings.TrimSpace(body["client_id"])
		if len(clientID) > 512 {
			writeErr(w, http.StatusBadRequest, "Google OAuth client ID is too long.")
			return
		}

		clientSecret := body["client_secret"]
		if len(clientSecret) > 256 {
			writeErr(w, http.StatusBadRequest, "Google OAuth client secret is too long.")
			return
		}

		redirectURI := strings.TrimSpace(body["redirect_uri"])
		if redirectURI != "" && !validRedirectURI(redirectURI) {
			writeErr(w, http.StatusBadRequest, "Redirect URI must be a valid HTTPS URL.")
			return
		}

		backendURL := strings.TrimSpace(body["backend_url"])
		if backendURL != "" && !validHTTPURL(backendURL) {
			writeErr(w, http.StatusBadRequest, "Backend URL must be a valid http(s) URL.")
			return
		}

		authURL := strings.TrimSpace(body["auth_url"])
		if authURL != "" && !validHTTPURL(authURL) {
			writeErr(w, http.StatusBadRequest, "Auth URL must be a valid http(s) URL.")
			return
		}

		prev := cfg.SettingsSnapshot()
		oauthChanged := clientID != prev.ClientID ||
			redirectURI != prev.RedirectURI ||
			(clientSecret != "" && clientSecret != prev.ClientSecret)
		if password != "" || oauthChanged {
			if !verifyStepUp(cfg, w, r, body, true) {
				return
			}
		}

		next := prev
		next.RootFolderID = root
		next.PrimaryDownloadAccount = primary
		next.AccountStorageCapBytes = capBytes
		next.AdminUsername = username
		// Absent keeps the stored value, so API clients that do not send the
		// field do not silently reset the setting.
		if raw, ok := body["admin_domain_only"]; ok {
			switch strings.ToLower(strings.TrimSpace(raw)) {
			case "1", "true", "yes", "on":
				next.AdminDomainOnly = true
			case "0", "false", "no", "off":
				next.AdminDomainOnly = false
			}
		}
		next.ClientID = clientID
		next.RedirectURI = redirectURI
		next.BackendURL = backendURL
		next.AuthURL = authURL
		if password != "" {
			hash, herr := crypto.HashPassword(password)
			if herr != nil {
				writeErr(w, http.StatusInternalServerError, "Failed to hash the admin password.")
				return
			}
			next.AdminPasswordHash = hash
		}
		if clientSecret != "" {
			next.ClientSecret = clientSecret
		}

		rootChanged := prev.RootFolderID != next.RootFolderID
		credentialChange := password != "" || prev.AdminUsername != next.AdminUsername
		sv, err := cfg.ApplySettingsCAS(prev, next, credentialChange)
		if errors.Is(err, config.ErrSettingsConflict) {
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"detail": "Settings changed concurrently. Reload the settings and try again.",
				"code":   "settings_conflict",
			})
			return
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to write the config file: "+err.Error())
			return
		}
		if rootChanged && pool != nil {
			pool.ClearCaches()
		}
		// Credential change revoked every other session in the same
		// persist; the caller gets a fresh cookie so they are not
		// logged out mid-settings.
		sessionsRevoked := credentialChange
		if sessionsRevoked {
			auditLog(cfg, "sessions_revoked", cfg.AdminUsername()+" (credential change)")
			if token, err := crypto.SignAdmin(cfg.SecretKey(), 120*time.Minute, sv); err == nil {
				setSessionCookie(cfg, w, r, token, 120*60)
			}
		}
		applied := cfg.SettingsSnapshot()
		reloadRequired := prev.BackendURL != applied.BackendURL ||
			prev.AuthURL != applied.AuthURL ||
			prev.AdminUsername != applied.AdminUsername
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":           "ok",
			"root_changed":     rootChanged,
			"reload_required":  reloadRequired,
			"sessions_revoked": sessionsRevoked,
		})
	})
}

// validHTTPURL accepts absolute http(s) URLs only.
func validHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

// validRedirectURI requires HTTPS like Google, allowing plain http only for
// loopback development redirects.
func validRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	return host == "localhost" || host == "127.0.0.1" || strings.HasSuffix(host, ".localhost")
}
