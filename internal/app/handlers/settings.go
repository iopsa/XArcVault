package handlers

import (
	"errors"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"unicode/utf8"
	"xarcvault/internal/app/config"
	"xarcvault/internal/app/crypto"
	"xarcvault/internal/app/drive"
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
	MustChangePassword     bool   `json:"must_change_password"`
	// SettingsVersion is the form-load snapshot version; the save
	// must send it back as settings_version (or If-Match) or it is
	// rejected with 409 settings_conflict.
	SettingsVersion string `json:"settings_version"`
	// EnvLocked lists settings overridden by environment variables;
	// panel edits to them neither take effect nor persist.
	EnvLocked []string `json:"env_locked,omitempty"`
	// ConfigWarnings surfaces load-time migration warnings
	// (including a best-effort secret reseal / must-change flag
	// persist that could not land) to the signed-in admin
	// instead of only the server log. Omitted under the
	// must-change gate, whose session gets no extra detail.
	ConfigWarnings []string `json:"config_warnings,omitempty"`
	// JournalPending: a backup-import journal is awaiting
	// restart recovery and mutations are blocked (503).
	JournalPending bool `json:"journal_pending,omitempty"`
	// JournalCleanupPending: a committed journal/marker could not
	// be fully removed. Non-blocking (no rollback is possible);
	// surfaced so the operator can restart/remove it manually.
	JournalCleanupPending bool `json:"journal_cleanup_pending,omitempty"`
}

// GetSettings mirrors GET /api/admin/settings (Bearer auth at the route).
func GetSettings(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// One lock for fields + version + TOTP state + env-locked
		// keys: the form and the version it must echo back always
		// describe the same moment.
		// One lock for every field below (warnings and journal
		// states included): separate getters could pair warnings
		// from after a reload with a must-change verdict from
		// before it. The handler-level must-change override is
		// ORed in after; it only ever adds gating.
		snap := cfg.SettingsSnapshotFull()
		s, version, totpEnabled, envLocked := snap.Settings, snap.Version, snap.TOTPEnabled, snap.EnvLocked
		mustChange := snap.MustChangePassword || mustChangeOverride.Load()
		journalPending := snap.JournalPending
		journalCleanupPending := snap.JournalCleanupPending
		var configWarnings []string
		if mustChange {
			// A session authenticated with the public default
			// password gets only what the forced-change form
			// needs: identifiers, URLs, cap, username, TOTP and
			// client-secret presence, env locks and warnings all
			// stay hidden until a real password is set. The save
			// pins every non-password field to its stored value,
			// so the blanked form cannot wipe them. Kept visible:
			// must_change_password, the settings version (CAS),
			// and journal_pending — the last because it explains
			// why even the password change is blocked and that a
			// restart is the exit; it carries no identifier.
			s.RootFolderID = ""
			s.PrimaryDownloadAccount = ""
			s.AccountStorageCapBytes = 0
			s.AdminUsername = ""
			s.AdminDomainOnly = false
			s.ClientID = ""
			s.ClientSecret = ""
			s.RedirectURI = ""
			s.BackendURL = ""
			s.AuthURL = ""
			totpEnabled = false
			envLocked = nil
			journalCleanupPending = false
		} else {
			configWarnings = snap.Warnings
		}
		w.Header().Set("ETag", `"`+version+`"`)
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
			TOTPEnabled:            totpEnabled,
			MustChangePassword:     mustChange,
			SettingsVersion:        version,
			EnvLocked:              envLocked,
			ConfigWarnings:         configWarnings,
			JournalPending:         journalPending,
			JournalCleanupPending:  journalCleanupPending,
		})
	})
}

// UpdateSettings mirrors POST /api/admin/settings: validates the submitted
// form, applies the values in-memory (immediately live) and persists them to
// oauth_config.json. Empty admin_password / client_secret keep the stored
// values; a root folder change also flushes every Drive pool cache.
//
// ANY auth/routing/pool-affecting change requires step-up proof
// (step_up_password / step_up_totp fields or X-Step-Up-* headers; see
// login.go): admin password, backend/auth URL, root folder,
// admin_domain_only, primary download account, storage cap, and OAuth
// credentials. A no-change save needs none. Routing/credential
// fields (everything except a storage-cap-only change) require BOTH
// factors when TOTP is enabled, like backup export/import.
//
// The save must carry the settings_version from the form load (body
// field or If-Match header): a stale form yields a real 409
// settings_conflict instead of a silent lost update, checked before
// step-up so a conflict never burns a TOTP code; the code is consumed
// inside the CAS apply, only after the CAS passes. Credential changes
// bump the session version in the same single persist.
//
// Env-locked fields (env_locked in the GET payload: backend/auth URL,
// admin_domain_only, storage cap) are discarded, not applied: a
// submitted value that differs from the env-forced one is reported in
// discarded_env_locked_fields, but it does not count as a change — no
// step-up is demanded for it, it is absent from changed_fields and the
// settings_updated audit entry, and even an invalid discarded value
// does not fail the save. The panel disables those fields; this is
// the API-side guarantee behind it.
//
// Absent optional fields preserve the stored value instead of
// wiping it: an API client sending only the fields it means to
// change (plus settings_version and step-up proof) must not reset
// routing/OAuth/pool settings it never mentioned. Presence is
// judged on the parsed text body, so a JSON null (dropped by
// parseTextBody, like any non-string) also preserves. Explicit
// values keep their existing semantics: an explicitly empty
// primary_download_account / client_id / redirect_uri /
// backend_url / auth_url clears that field, an explicitly empty
// admin_password / client_secret keeps the stored secret, and an
// explicitly empty/invalid root_folder_id or cap is still a 400
// (those two have no cleared state).
func UpdateSettings(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if journalPendingBlock(cfg, w) {
			return
		}
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}

		// Env-locked keys up front: their submitted values are
		// discarded (see above), so validation below must not
		// reject a save over a value that will never apply. The
		// authoritative prev/version snapshot is still taken after
		// validation, as before.
		// EnvLockedKeys only: a full snapshot here would also
		// hash the settings version, which the authoritative
		// snapshot below recomputes after validation anyway.
		envLockedKeys := cfg.EnvLockedKeys()
		locked := make(map[string]bool, len(envLockedKeys))
		for _, k := range envLockedKeys {
			locked[k] = true
		}
		// Forced default-password change: every field except the
		// password is pinned to its stored value below, so their
		// validation must not block the save — the GET payload
		// redacts them to empty, and a fresh install may not have
		// valid values stored yet either.
		mustChange := mustChangeEffective(cfg)

		_, rootPresent := body["root_folder_id"]
		root := config.TrimIdentifier(body["root_folder_id"])
		if rootPresent && !mustChange && (root == "" || root == rootPlaceholder || !isValidDriveID(root)) {
			writeErr(w, http.StatusBadRequest, "A valid root folder ID is required.")
			return
		}

		_, primaryPresent := body["primary_download_account"]
		primary := strings.ToLower(config.TrimIdentifier(body["primary_download_account"]))
		if primaryPresent && !mustChange && primary != "" && !drive.ValidAccountEmail(primary) {
			writeErr(w, http.StatusBadRequest, "Primary download account must be a valid email address.")
			return
		}

		capRaw, capPresent := body["account_storage_cap_gib"]
		capRaw = strings.TrimSpace(capRaw)
		gib, capErr := strconv.ParseFloat(capRaw, 64)
		capValid := capPresent && capRaw != "" && capErr == nil &&
			!math.IsNaN(gib) && gib >= 0 && gib <= 1024*1024
		// Absent preserves the stored cap; present-but-invalid
		// (including explicitly empty) is still a 400.
		if capPresent && !capValid && !locked["account_storage_cap_bytes"] && !mustChange {
			if capRaw == "" {
				writeErr(w, http.StatusBadRequest, "Account storage cap (GiB) is required.")
			} else {
				writeErr(w, http.StatusBadRequest, "Account storage cap must be a number between 0 and 1048576 GiB.")
			}
			return
		}
		var capBytes int64
		if capValid {
			capBytes = int64(math.Round(gib * 1073741824))
		}

		// admin_username is accepted and ignored: login is
		// password-only, and the stored value is kept only for
		// config/backup compatibility. It never counts as a
		// change and never triggers step-up.

		password := body["admin_password"]
		// Minimum 12 applies to NEW passwords only (including the
		// forced default-password change, which shares this path):
		// an existing shorter password keeps working at login,
		// which has no length check.
		if password != "" && utf8.RuneCountInString(password) < 12 {
			writeErr(w, http.StatusBadRequest, "Admin password must be at least 12 characters.")
			return
		}
		if len(password) > 72 {
			writeErr(w, http.StatusBadRequest, "Admin password must be at most 72 characters.")
			return
		}
		// The public default is never an acceptable new password,
		// gated or not: setting it outside the forced-change flow
		// would silently re-arm the known credential (and the
		// must-change flag only re-engages at the next login).
		if password == config.DefaultAdminPassword {
			writeErr(w, http.StatusBadRequest, "Admin password must not be the public default password.")
			return
		}

		// Same shape check as the wizard and backup import
		// (config.ValidGoogleClientID): a non-Google client_id
		// saved here was previously accepted, then refused by
		// backup export and sent to Google verbatim. Empty
		// still clears the stored ID; change detection and
		// step-up below compare the normalized value as before.
		_, clientIDPresent := body["client_id"]
		clientID := config.TrimIdentifier(body["client_id"])
		if clientIDPresent && !mustChange && clientID != "" && !config.ValidGoogleClientID(clientID) {
			writeErr(w, http.StatusBadRequest, "Google OAuth client ID must end with .apps.googleusercontent.com (max 512 characters).")
			return
		}

		clientSecret := body["client_secret"]
		if !mustChange && len(clientSecret) > 256 {
			writeErr(w, http.StatusBadRequest, "Google OAuth client secret is too long.")
			return
		}

		// URLs are canonicalized through the shared config
		// canonicalizer (trim, lowercase scheme/host, strip default
		// port; reject userinfo/bad port/whitespace), and the
		// canonical form is what gets stored and compared — the
		// same rules env and config-file values go through.
		_, redirectPresent := body["redirect_uri"]
		redirectURI, err := config.CanonicalRedirectURL(body["redirect_uri"])
		if redirectPresent && err != nil && !mustChange {
			writeErr(w, http.StatusBadRequest, "Redirect URI must be a valid HTTPS URL.")
			return
		}
		if redirectPresent && !mustChange && cfg.AppDomainSet() && !config.RedirectURIHostMatchesAppDomain(redirectURI, cfg.AppDomain()) {
			writeErr(w, http.StatusBadRequest, "Redirect URI host must match APP_DOMAIN or a subdomain of it.")
			return
		}
		_, backendPresent := body["backend_url"]
		backendURL, backendErr := config.CanonicalOriginURL(body["backend_url"])
		if backendPresent && backendErr != nil && !locked["backend_url"] && !mustChange {
			writeErr(w, http.StatusBadRequest, "Backend URL must be a valid http(s) URL.")
			return
		}
		_, authPresent := body["auth_url"]
		authURL, authErr := config.CanonicalOriginURL(body["auth_url"])
		if authPresent && authErr != nil && !locked["auth_url"] && !mustChange {
			writeErr(w, http.StatusBadRequest, "Auth URL must be a valid http(s) URL.")
			return
		}

		prev, currentVersion, _, _ := cfg.SettingsSnapshotWithVersion()
		// Form-load snapshot check, before step-up: a stale form is a
		// 409 and must not consume a TOTP code or a bcrypt compare.
		// prev and currentVersion come from one lock acquisition, so
		// the CAS base and the version check cannot straddle a
		// concurrent save.
		version := strings.Trim(strings.TrimSpace(body["settings_version"]), `"`)
		if version == "" {
			version = strings.Trim(strings.TrimSpace(r.Header.Get("If-Match")), `"`)
		}
		if version == "" || version != currentVersion {
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"detail": "Settings changed since they were loaded (or no settings_version was sent). Reload the settings and try again.",
				"code":   "settings_conflict",
			})
			return
		}

		// next starts as prev and only present fields overwrite
		// it, so absent fields preserve their stored values and
		// never count as changes (no step-up demanded for them).
		next := prev
		if rootPresent {
			next.RootFolderID = root
		}
		if primaryPresent {
			next.PrimaryDownloadAccount = primary
		}
		// Env-locked fields keep the env-forced (prev) value; the
		// submitted edit is discarded and reported below instead of
		// counting as a change. setSettingsLocked would re-apply
		// the env value anyway — pinning it here is what keeps the
		// change/step-up/audit accounting honest.
		if capPresent && !locked["account_storage_cap_bytes"] {
			next.AccountStorageCapBytes = capBytes
		}
		// Absent keeps the stored value, so API clients that do not send the
		// field do not silently reset the setting.
		domainOnlyDiscarded := false
		if raw, ok := body["admin_domain_only"]; ok {
			var parsed, valid bool
			switch strings.ToLower(strings.TrimSpace(raw)) {
			case "1", "true", "yes", "on":
				parsed, valid = true, true
			case "0", "false", "no", "off":
				parsed, valid = false, true
			}
			switch {
			case mustChange:
				// Pinned below; an invalid submitted value must
				// not block the forced password change.
			case locked["admin_domain_only"]:
				domainOnlyDiscarded = !valid || parsed != prev.AdminDomainOnly
			case !valid:
				writeErr(w, http.StatusBadRequest, "admin_domain_only must be true or false.")
				return
			default:
				next.AdminDomainOnly = parsed
			}
		}
		if clientIDPresent {
			next.ClientID = clientID
		}
		if redirectPresent {
			next.RedirectURI = redirectURI
		}
		if backendPresent && !locked["backend_url"] {
			next.BackendURL = backendURL
		}
		if authPresent && !locked["auth_url"] {
			next.AuthURL = authURL
		}

		if mustChange {
			// Forced default-password change: only the password may
			// change; every other submitted field is pinned to its
			// stored value (a fresh install may not have a root
			// folder or OAuth credentials yet).
			root = prev.RootFolderID
			next = prev
		}

		// Discarded env-locked edits, in changed_fields order: a
		// present submitted value that would not have matched the
		// env-forced one (an invalid one included). Absent fields
		// and exact resubmits of the env value are not discards.
		//
		// The cap is compared against the env-forced value BEFORE
		// the validity classification: ACCOUNT_STORAGE_CAP_BYTES
		// accepts any non-negative int64, so an env cap over the
		// panel's 1 PiB (1048576 GiB) input limit is legitimate,
		// and the untouched field resubmits it as a GiB value
		// capValid rejects. Judging by capValid first reported
		// that untouched resubmit as a discarded edit on every
		// save. The float-division equality is the exact value
		// the panel sends for an untouched field
		// (String(bytes / 2^30), including at the int64 ceiling
		// where the byte count itself no longer fits); the
		// rounded-bytes comparison covers a resubmit spelled at
		// a different precision that still rounds to the env
		// byte count.
		capMatchesEnv := false
		if capPresent && capRaw != "" && capErr == nil &&
			!math.IsNaN(gib) && !math.IsInf(gib, 0) && gib >= 0 {
			roundedCapBytes := math.Round(gib * 1073741824)
			capMatchesEnv = gib == float64(prev.AccountStorageCapBytes)/1073741824 ||
				(roundedCapBytes < 9223372036854775808.0 &&
					int64(roundedCapBytes) == prev.AccountStorageCapBytes)
		}
		discarded := []string{}
		if locked["account_storage_cap_bytes"] && capPresent && !capMatchesEnv {
			discarded = append(discarded, "account_storage_cap_bytes")
		}
		if domainOnlyDiscarded {
			discarded = append(discarded, "admin_domain_only")
		}
		if locked["backend_url"] && backendPresent &&
			(backendErr != nil || backendURL != prev.BackendURL) {
			discarded = append(discarded, "backend_url")
		}
		if locked["auth_url"] && authPresent &&
			(authErr != nil || authURL != prev.AuthURL) {
			discarded = append(discarded, "auth_url")
		}
		if clientSecret != "" && !mustChange {
			// Under must-change the secret is pinned like every
			// other non-password field; applying it here (after
			// the pin above) would let a default-password session
			// rotate the OAuth client secret.
			next.ClientSecret = clientSecret
		}

		// Every field this form can change is auth-, routing- or
		// pool-affecting, so any actual change requires step-up.
		changed := []string{}
		for _, f := range []struct {
			name    string
			changed bool
		}{
			{"root_folder_id", prev.RootFolderID != next.RootFolderID},
			{"primary_download_account", prev.PrimaryDownloadAccount != next.PrimaryDownloadAccount},
			{"account_storage_cap_bytes", prev.AccountStorageCapBytes != next.AccountStorageCapBytes},
			{"admin_password", password != ""},
			{"admin_domain_only", prev.AdminDomainOnly != next.AdminDomainOnly},
			{"client_id", prev.ClientID != next.ClientID},
			{"client_secret", !mustChange && clientSecret != "" && clientSecret != prev.ClientSecret},
			{"redirect_uri", prev.RedirectURI != next.RedirectURI},
			{"backend_url", prev.BackendURL != next.BackendURL},
			{"auth_url", prev.AuthURL != next.AuthURL},
		} {
			// Env-locked names never count as changed (next is
			// pinned to prev for them above; this guard keeps the
			// invariant explicit if a field is added later).
			if f.changed && !locked[f.name] {
				changed = append(changed, f.name)
			}
		}
		// Enabling admin_domain_only without APP_DOMAIN set
		// would block loopback while no trusted domain host
		// exists to sign in from — a self-lockout. Reject the
		// false->true flip here, before step-up verification
		// (no bcrypt compare, no TOTP consumption). An
		// already-on value (env/hand-edited) resubmitted
		// unchanged is not a flip and stays saveable, and
		// turning it off is always allowed.
		if !prev.AdminDomainOnly && next.AdminDomainOnly && !cfg.AppDomainSet() {
			writeErr(w, http.StatusBadRequest, "Set APP_DOMAIN to your panel domain before enabling admin_domain_only; without it, enabling domain-only access would lock you out.")
			return
		}
		// Forced default-password change: the save must set a new
		// password (not the public default) and change nothing else.
		if mustChange {
			if password == "" || password == config.DefaultAdminPassword {
				writeJSON(w, http.StatusForbidden, map[string]interface{}{
					"detail":               "Set a new admin password (not the default) to continue.",
					"code":                 "must_change_password",
					"must_change_password": true,
				})
				return
			}
			for _, name := range changed {
				if name != "admin_password" {
					writeJSON(w, http.StatusForbidden, map[string]interface{}{
						"detail":               "Change the default password first; other settings can be changed afterwards.",
						"code":                 "must_change_password",
						"must_change_password": true,
					})
					return
				}
			}
		}
		var totpCounter int64
		consumeTOTP := false
		totpSecretHash := ""
		var proof stepUpProof
		haveProof := false

		if len(changed) > 0 {
			// Both factors for routing/credential fields; a
			// cap-only change keeps either-factor step-up.
			mode := stepUpEither
			for _, name := range changed {
				if name != "account_storage_cap_bytes" {
					mode = stepUpBoth
					break
				}
			}
			p, ok := verifyStepUpDeferred(cfg, w, r, body, mode)
			if !ok {
				return
			}
			proof, haveProof = p, true
			totpCounter, consumeTOTP, totpSecretHash = p.counter, p.consume, p.secretHash
		}
		if password != "" {
			hash, herr := crypto.HashPassword(password)
			if herr != nil {
				writeErr(w, http.StatusInternalServerError, "Failed to hash the admin password.")
				return
			}
			next.AdminPasswordHash = hash
		}

		rootChanged := prev.RootFolderID != next.RootFolderID
		capChanged := prev.AccountStorageCapBytes != next.AccountStorageCapBytes
		credentialChange := password != ""
		// Hold the config write lock across the apply AND the
		// session-cookie reissue below: a concurrent credential
		// change (or secret rotation at the session-version bound,
		// which can land on the same version number) must not
		// interleave between the apply and signing the replacement
		// cookie, or the caller could be handed a cookie signed
		// with a secret/version pair that was never theirs.
		unlockWrites := cfg.LockWrites()
		// Journal + session + proof-generation recheck under
		// the lock: an import marking journal-pending, a
		// revocation, or a credential rotation while this save
		// queued/verified must refuse here (503/401/403), not
		// apply over the new state or fail as a generic 500
		// from the persist gate.
		if journalPendingBlock(cfg, w) {
			unlockWrites()
			return
		}
		if sessionPresented(r) && !sessionStillValid(cfg, r) {
			unlockWrites()
			writeErr(w, http.StatusUnauthorized, "Session revoked. Sign in again.")
			return
		}
		// Domain-only was already on in the CAS base snapshot:
		// a loopback session must not save (route auth judged
		// the host before queueing). The flip-ON save itself
		// (prev off) is exempt, and a concurrent flip-on
		// changes the settings version, so the CAS below
		// refuses a save whose base predates it.
		if prev.AdminDomainOnly && isLocalHost(hostHeader(r)) {
			unlockWrites()
			writeErr(w, http.StatusForbidden, "Access denied.")
			return
		}
		if haveProof && !proof.checkGenerationLocked(cfg, w, r) {
			unlockWrites()
			return
		}
		// Must-change flip recheck, judged fresh under the
		// lock: the pinning decision above used the
		// entry-time state, but a legacy ChangeMe login can
		// flip the gate while this save queued/verified
		// (without touching Settings, so the CAS still
		// passes). This route is the forced-change exit, so
		// a password-only save still applies; any
		// non-password change refuses exactly as if the
		// gate had been up at entry.
		if mustChangeEffective(cfg) && !mustChange {
			for _, name := range changed {
				if name != "admin_password" {
					unlockWrites()
					writeJSON(w, http.StatusForbidden, map[string]interface{}{
						"detail":               "Change the default password first; other settings can be changed afterwards.",
						"code":                 "must_change_password",
						"must_change_password": true,
					})
					return
				}
			}
			if password == "" {
				unlockWrites()
				writeJSON(w, http.StatusForbidden, map[string]interface{}{
					"detail":               "Set a new admin password (not the default) to continue.",
					"code":                 "must_change_password",
					"must_change_password": true,
				})
				return
			}
		}
		// The plaintext password was already rejected if it
		// was the public default (above, before hashing), so
		// the config layer need not bcrypt-compare the fresh
		// hash against the default a third time.
		sv, err := cfg.ApplySettingsCASVersionedLockedTrustedPassword(prev, next, credentialChange, version, totpCounter, consumeTOTP, totpSecretHash)
		if config.IsConfigWriteLanded(err) {
			// Live in memory+disk; durability unconfirmed.
			log.Printf("writing config file: %s", logErrStatus(err))
			err = nil
		}
		if errors.Is(err, config.ErrSettingsConflict) {
			unlockWrites()
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"detail": "Settings changed concurrently. Reload the settings and try again.",
				"code":   "settings_conflict",
			})
			return
		}
		if errors.Is(err, config.ErrTOTPReplay) {
			unlockWrites()
			writeStepUpErr(w, r, http.StatusForbidden, "step_up_failed",
				"Step-up authentication failed: the two-factor code was already used.")
			return
		}
		if errors.Is(err, config.ErrJournalPending) {
			unlockWrites()
			journalPendingBlock(cfg, w)
			return
		}
		if err != nil {
			unlockWrites()
			log.Printf("writing config file: %s", logErrStatus(err))
			writeErr(w, http.StatusInternalServerError, "Failed to write the config file.")
			return
		}
		if pool != nil && rootChanged {
			pool.ClearCaches()
		} else if pool != nil && capChanged {
			// Cached quotas embed the old cap's effective
			// limit/free; without this the panel and upload
			// selection keep using it until the quota TTL.
			pool.InvalidateQuotaAll()
		}
		// Credential change revoked every other session in the same
		// persist; the caller gets a fresh cookie so they are not
		// logged out mid-settings.
		sessionsRevoked := credentialChange
		if sessionsRevoked {
			// Still under LockWrites (see above): snap is exactly
			// the state this apply installed, secret included.
			if snap := cfg.AuthSnapshot(); snap.SessionVersion == sv {
				if token, err := crypto.SignAdmin(snap.SecretKey, 120*time.Minute, sv); err == nil {
					setSessionCookie(cfg, w, r, token, 120*60)
				} else {
					log.Printf("reissuing session cookie after credential change: %s", logErrStatus(err))
				}
			} else {
				log.Printf("session version moved during credential change; caller must sign in again")
			}
		}
		unlockWrites()
		if haveProof {
			// CAS landed, consuming any deferred TOTP counter
			// in its persist: the proof earns its success-IP
			// exemption now, not at verify time (a conflicted
			// or replayed save must not grant it). Eligibility
			// was judged at verify time, so a forced-change
			// save under the default password still earns none.
			proof.recordSuccessIP()
		}
		if credentialChange {
			// The new password is persisted (and is never the
			// public default — rejected above), so any
			// unpersisted must-change override is discharged.
			mustChangeOverride.Store(false)
		}
		// Client ID/secret rotation must reach the live pool (see
		// UpdateOAuthCredentials): pooled clients captured the old
		// secret at Load time.
		poolReloadFailed := false
		poolReloadDegraded := false
		reconnect := []string{}
		reconnectUnknown := false
		if pool != nil {
			needsReload := pool.ReloadDirty()
			for _, name := range changed {
				if name == "client_id" || name == "client_secret" {
					needsReload = true
					break
				}
			}
			if needsReload {
				// Degraded (snapshot swapped, another
				// account broken) is labelled distinctly
				// from failed (old snapshot still pooled):
				// see poolReloadOutcome.
				err := reloadPoolAfterMutation(r.Context(), pool)
				if err != nil {
					log.Printf("pool reload after settings credential change: %s", logErrStatus(err))
				}
				poolReloadFailed, poolReloadDegraded = poolReloadOutcome(err, pool)
			}
			// Only on credential change / dirty-retry reload:
			// ReconnectRequiredAccounts decrypts the whole token
			// store, and an unrelated save (cap, root) must not
			// pay it or re-toast the same warning.
			if needsReload {
				if list, err := pool.ReconnectRequiredAccounts(); err != nil {
					// Surface it: an empty list here reads as "no
					// account needs reconnect" — false assurance.
					log.Printf("listing reconnect-required accounts: %s", logErrStatus(err))
					reconnectUnknown = true
				} else {
					reconnect = list
				}
			}
		}
		if sessionsRevoked {
			auditLog(cfg, "sessions_revoked", cfg.AdminUsername()+" (credential change)")
		}
		if len(changed) > 0 {
			auditLog(cfg, "settings_updated", cfg.AdminUsername()+" changed "+strings.Join(changed, ","))
		}
		applied, newVersion, _, envLocked := cfg.SettingsSnapshotWithVersion()
		reloadRequired := prev.BackendURL != applied.BackendURL ||
			prev.AuthURL != applied.AuthURL
		w.Header().Set("ETag", `"`+newVersion+`"`)
		resp := map[string]interface{}{
			"status":           "ok",
			"root_changed":     rootChanged,
			"reload_required":  reloadRequired,
			"sessions_revoked": sessionsRevoked,
			"settings_version": newVersion,
			"changed_fields":   changed,
			"env_locked":       envLocked,
			// Edits to env-locked fields that were discarded
			// rather than applied (never in changed_fields).
			"discarded_env_locked_fields": discarded,
			"pool_reload_failed":          poolReloadFailed,
			"pool_reload_degraded":        poolReloadDegraded,
			"reconnect_required_accounts": reconnect,
			"reconnect_required_unknown":  reconnectUnknown,
		}
		if poolReloadDegraded {
			resp["warning"] = poolReloadDegradedWarning
		}
		writeJSON(w, http.StatusOK, resp)
	})
}
