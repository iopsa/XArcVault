package handlers

import (
	"log"
	"net/http"
	"strings"

	"drivestash/internal/app/config"
	"drivestash/internal/app/drive"
)

// UpdateOAuthCredentials mirrors POST /api/admin/oauth/credentials: validates
// the format and stores the three OAuth fields via config.ApplyOAuthCredentials.
// An empty client_secret keeps the stored secret, matching the settings panel.
// Changing OAuth credentials requires BOTH step-up factors when
// TOTP is enabled (step_up_password + step_up_totp body fields or
// X-Step-Up-* headers; see login.go), like other credential fields.
// Format validation runs before step-up so a malformed form does not
// burn a TOTP code. The change is audit-logged by field name.
func UpdateOAuthCredentials(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if journalPendingBlock(cfg, w) {
			return
		}
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		clientID := config.TrimIdentifier(body["client_id"])
		if !config.ValidGoogleClientID(clientID) {
			writeErr(w, http.StatusBadRequest, "A valid Google OAuth client ID is required.")
			return
		}

		clientSecret := body["client_secret"]
		if len(clientSecret) > 256 {
			writeErr(w, http.StatusBadRequest, "Google OAuth client secret is too long.")
			return
		}

		redirectURI, err := config.CanonicalRedirectURL(body["redirect_uri"])
		if err != nil || redirectURI == "" {
			writeErr(w, http.StatusBadRequest, "A valid HTTPS redirect URI is required.")
			return
		}
		if cfg.AppDomainSet() && !config.RedirectURIHostMatchesAppDomain(redirectURI, cfg.AppDomain()) {
			writeErr(w, http.StatusBadRequest, "Redirect URI host must match APP_DOMAIN or a subdomain of it.")
			return
		}

		// Snapshot proof before the write lock (bcrypt outside
		// it), confirmed under the lock; the changed-field audit
		// and apply still describe one locked moment, and a
		// concurrent credential/password change invalidates the
		// proof instead of being overwritten by it.
		proof, ok := verifyStepUpDeferred(cfg, w, r, body, stepUpBoth)
		if !ok {
			return
		}
		unlockWrites := cfg.LockWrites()
		locked := true
		defer func() {
			if locked {
				unlockWrites()
			}
		}()
		prev := cfg.SettingsSnapshot()
		var changed []string
		if clientID != prev.ClientID {
			changed = append(changed, "client_id")
		}
		if clientSecret != "" && clientSecret != prev.ClientSecret {
			changed = append(changed, "client_secret")
		}
		if redirectURI != prev.RedirectURI {
			changed = append(changed, "redirect_uri")
		}
		if !proof.confirmLockedNoConsume(cfg, w, r) {
			return
		}
		// Counter consumption folds into the apply's single
		// persist instead of a separate consume rewrite.
		applyErr := cfg.ApplyOAuthCredentialsWithTOTPLocked(clientID, clientSecret, redirectURI, proof.counter, proof.consume, proof.secretHash)
		if config.IsConfigWriteLanded(applyErr) {
			log.Printf("writing OAuth credentials: %s", logErrStatus(applyErr))
			applyErr = nil
		}
		if applyErr != nil {
			// Error response after releasing the write lock
			// (round 9 M8): a slow client must not pin it.
			unlockWrites()
			locked = false
			if writeCombinedTOTPError(cfg, w, r, applyErr) {
				return
			}
			log.Printf("writing OAuth credentials: %s", logErrStatus(applyErr))
			writeErr(w, http.StatusInternalServerError, "Failed to write the config file.")
			return
		}
		changedAudit := ""
		if len(changed) > 0 {
			changedAudit = cfg.AdminUsername() + " changed " + strings.Join(changed, ",")
		}
		// Reload the live pool after a client_id/client_secret
		// rotation: pooled OAuth clients captured the old secret in
		// their oauth2.Config at Load time, so without this every
		// refresh keeps using the (possibly just-deleted) old secret
		// until a restart/connect/delete happens to reload. Done
		// after releasing the write lock; a reload failure is logged
		// and reported but does not undo the stored credentials.
		reloadFailed := false
		reloadDegraded := false
		needsReload := false
		for _, name := range changed {
			if name == "client_id" || name == "client_secret" {
				needsReload = true
			}
		}
		// A previous rotation whose pool reload failed leaves the
		// pool dirty: a no-change re-save must retry the reload,
		// not report plain success while pooled clients keep
		// refreshing with the old (possibly revoked) secret.
		if pool != nil && pool.ReloadDirty() {
			needsReload = true
		}
		unlockWrites()
		locked = false
		// Combined apply landed (counter consumed in its
		// persist): the deferred proof earns its exemption.
		proof.recordSuccessIP()
		if changedAudit != "" {
			auditLog(cfg, "oauth_credentials_updated", changedAudit)
		}
		if needsReload && pool != nil {
			// Degraded (snapshot swapped, another account
			// broken) is labelled distinctly from failed
			// (old snapshot still pooled): poolReloadOutcome.
			err := reloadPoolAfterMutation(r.Context(), pool)
			if err != nil {
				log.Printf("pool reload after OAuth credential change: %s", logErrStatus(err))
			}
			reloadFailed, reloadDegraded = poolReloadOutcome(err, pool)
		}
		// Accounts still bound to a different client ID are not
		// reached by the rotation; name them so the panel can
		// tell the admin to reconnect them.
		reconnect := []string{}
		reconnectUnknown := false
		// Only when credentials changed or a dirty reload was
		// retried: the check decrypts the whole token store.
		if pool != nil && needsReload {
			if list, err := pool.ReconnectRequiredAccounts(); err != nil {
				// Surface it: an empty list here reads as "no
				// account needs reconnect" — false assurance.
				log.Printf("listing reconnect-required accounts: %s", logErrStatus(err))
				reconnectUnknown = true
			} else {
				reconnect = list
			}
		}
		resp := map[string]interface{}{
			"status":                      "ok",
			"pool_reload_failed":          reloadFailed,
			"pool_reload_degraded":        reloadDegraded,
			"reconnect_required_accounts": reconnect,
			"reconnect_required_unknown":  reconnectUnknown,
		}
		if reloadDegraded {
			resp["warning"] = poolReloadDegradedWarning
		}
		writeJSON(w, http.StatusOK, resp)
	})
}
