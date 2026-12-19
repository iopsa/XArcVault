package handlers

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/crypto"
)

// TOTP two-factor management. Setup only generates a candidate secret —
// nothing is stored until Enable proves the authenticator produces valid
// codes, so abandoning setup cannot lock the admin out. All routes attach
// RequireAuth.

// TOTPSetup handles POST /api/admin/totp/setup. Generating a
// candidate secret requires step-up proof (the password, since
// TOTP is not enabled yet), so a stolen session cannot even start
// enrollment.
func TOTPSetup(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if journalPendingBlock(cfg, w) {
			return
		}
		body, ok := parseOptionalTextBody(cfg, w, r)
		if !ok {
			return
		}
		if cfg.TOTPSecret() != "" {
			writeErr(w, http.StatusConflict, "Two-factor authentication is already enabled.")
			return
		}
		// Snapshot proof before the write lock (bcrypt outside
		// it), confirmed under the lock with the enabled-check
		// repeated there: a candidate is never issued after 2FA
		// was just enabled, and the proof is bound to the
		// credential generation it was checked against.
		proof, ok := verifyStepUpDeferred(cfg, w, r, body, stepUpPasswordOnly)
		if !ok {
			return
		}
		unlockWrites := cfg.LockWrites()
		var releaseOnce sync.Once
		releaseWrites := func() { releaseOnce.Do(unlockWrites) }
		defer releaseWrites()
		if cfg.TOTPSecret() != "" {
			writeErr(w, http.StatusConflict, "Two-factor authentication is already enabled.")
			return
		}
		if !proof.confirmLocked(cfg, w, r) {
			return
		}
		secret, err := crypto.GenerateTOTPSecret()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to generate a TOTP secret.")
			return
		}
		releaseWrites()
		auditLogReq(cfg, r, "totp_setup_candidate", cfg.AdminUsername())
		label := url.PathEscape("XArcVault:" + cfg.AdminUsername())
		uri := "otpauth://totp/" + label + "?secret=" + secret +
			"&issuer=XArcVault&algorithm=SHA1&digits=6&period=30"
		writeJSON(w, http.StatusOK, map[string]string{
			"secret":      secret,
			"otpauth_uri": uri,
		})
	})
}

// TOTPEnable handles POST /api/admin/totp/enable {secret, code}: verifies a
// code against the candidate secret, then stores it encrypted at rest.
// Enrollment requires step-up proof with the current password
// (step_up_password field or X-Step-Up-Password-B64 header) so a stolen
// session cannot enroll an attacker's authenticator. Enabling bumps
// the session version (revoking other sessions) in the same persist;
// the caller receives a fresh session cookie.
func TOTPEnable(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if journalPendingBlock(cfg, w) {
			return
		}
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		if cfg.TOTPSecret() != "" {
			writeErr(w, http.StatusConflict, "Two-factor authentication is already enabled.")
			return
		}
		// Secret shape before step-up: a malformed candidate
		// is a predictable refusal and must not burn a bcrypt
		// compare (same ordering as OAuth credential format
		// checks). 16..64 decoded bytes: at least 128 bits,
		// and capped so an oversized client-supplied secret
		// cannot bloat the encrypted config / every HMAC.
		secret := strings.TrimSpace(body["secret"])
		if n, err := crypto.TOTPSecretBytes(secret); err != nil || n < 16 || n > 64 {
			writeErr(w, http.StatusBadRequest, "The two-factor secret is too weak; use the generated secret.")
			return
		}
		// Snapshot proof before the write lock, confirmed under
		// it (journal + credential generation + session), so a
		// concurrent password change / revocation / import
		// cannot leave enrollment authorized by stale proof,
		// while bcrypt never holds the lock.
		proof, ok := verifyStepUpDeferred(cfg, w, r, body, stepUpPasswordOnly)
		if !ok {
			return
		}
		unlockWrites := cfg.LockWrites()
		var releaseOnce sync.Once
		releaseWrites := func() { releaseOnce.Do(unlockWrites) }
		defer releaseWrites()
		if cfg.TOTPSecret() != "" {
			writeErr(w, http.StatusConflict, "Two-factor authentication is already enabled.")
			return
		}
		// confirmLocked already rechecks session + must-change
		// + domain-only under the lock; no second recheck.
		if !proof.confirmLocked(cfg, w, r) {
			return
		}
		counter, valid := crypto.VerifyTOTPCounter(secret, body["code"], time.Now())
		if !valid {
			writeErr(w, http.StatusBadRequest, "The two-factor code does not match the secret.")
			return
		}
		sv, err := cfg.EnableTOTPLocked(secret, counter)
		if config.IsConfigWriteLanded(err) {
			log.Printf("TOTP change landed, durability unconfirmed: %v", err)
			err = nil
		}
		if errors.Is(err, config.ErrTOTPAlreadyEnabled) {
			writeErr(w, http.StatusConflict, "Two-factor authentication is already enabled.")
			return
		}
		if err != nil {
			log.Printf("storing TOTP secret: %v", err)
			writeErr(w, http.StatusInternalServerError, "Failed to store the TOTP secret.")
			return
		}
		username := cfg.AdminUsername()
		// Sign inside the lock with the post-enrollment snapshot, so
		// the reissued cookie's key/version pair is consistent even
		// if enrollment rotated the secret at the version bound.
		if snap := cfg.AuthSnapshot(); snap.SessionVersion == sv {
			if token, err := crypto.SignAdmin(snap.SecretKey, 120*time.Minute, sv); err == nil {
				setSessionCookie(cfg, w, r, token, 120*60)
			} else {
				log.Printf("reissuing session cookie after TOTP change: %v", err)
			}
		} else {
			log.Printf("session version moved during TOTP change; caller must sign in again")
		}
		// Release before audit + response: a slow client
		// must not hold the config writer for the write.
		releaseWrites()
		auditLog(cfg, "totp_enabled", username)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok": true, "totp_enabled": true, "sessions_revoked": true,
		})
	})
}

// TOTPDisable handles POST /api/admin/totp/disable: requires BOTH
// step-up factors — the current password AND a fresh TOTP code
// (step_up_password + step_up_totp fields or X-Step-Up-* headers; the
// legacy {password} / {code} fields are accepted as aliases) — so
// neither a stolen session nor a leaked password alone can strip
// 2FA. Disabling bumps the session version in the same persist and
// reissues the caller's session cookie.
func TOTPDisable(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if journalPendingBlock(cfg, w) {
			return
		}
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		if cfg.TOTPSecret() == "" {
			writeErr(w, http.StatusConflict, "Two-factor authentication is not enabled.")
			return
		}
		if body["step_up_password"] == "" && body["password"] != "" {
			body["step_up_password"] = body["password"]
		}
		if body["step_up_totp"] == "" && body["code"] != "" {
			body["step_up_totp"] = body["code"]
		}
		// Snapshot proof (both factors) before the lock,
		// confirmed under it against the exact credential
		// generation that gets disabled; TOTP consumed there.
		proof, ok := verifyStepUpDeferred(cfg, w, r, body, stepUpBoth)
		if !ok {
			return
		}
		unlockWrites := cfg.LockWrites()
		var releaseOnce sync.Once
		releaseWrites := func() { releaseOnce.Do(unlockWrites) }
		defer releaseWrites()
		if cfg.TOTPSecret() == "" {
			writeErr(w, http.StatusConflict, "Two-factor authentication is not enabled.")
			return
		}
		if !proof.confirmLockedNoConsume(cfg, w, r) {
			return
		}
		// Counter validated + cleared in the disable's single
		// persist, not consumed in a separate rewrite first.
		sv, err := cfg.DisableTOTPWithTOTPLocked(proof.counter, proof.consume, proof.secretHash)
		if config.IsConfigWriteLanded(err) {
			log.Printf("TOTP change landed, durability unconfirmed: %v", err)
			err = nil
		}
		if writeCombinedTOTPError(cfg, w, r, err) {
			return
		}
		if errors.Is(err, config.ErrTOTPNotEnabled) {
			writeErr(w, http.StatusConflict, "Two-factor authentication is not enabled.")
			return
		}
		if err != nil {
			log.Printf("disabling TOTP: %v", err)
			writeErr(w, http.StatusInternalServerError, "Failed to disable two-factor authentication.")
			return
		}
		username := cfg.AdminUsername()
		if snap := cfg.AuthSnapshot(); snap.SessionVersion == sv {
			if token, err := crypto.SignAdmin(snap.SecretKey, 120*time.Minute, sv); err == nil {
				setSessionCookie(cfg, w, r, token, 120*60)
			} else {
				log.Printf("reissuing session cookie after TOTP change: %v", err)
			}
		} else {
			log.Printf("session version moved during TOTP change; caller must sign in again")
		}
		releaseWrites()
		// Combined apply landed (counter consumed in its
		// persist): the deferred proof earns its exemption.
		proof.recordSuccessIP()
		auditLog(cfg, "totp_disabled", username)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok": true, "totp_enabled": false, "sessions_revoked": true,
		})
	})
}
