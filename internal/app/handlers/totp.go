package handlers

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/crypto"
)

// TOTP two-factor management. Setup only generates a candidate secret —
// nothing is stored until Enable proves the authenticator produces valid
// codes, so abandoning setup cannot lock the admin out. All routes attach
// RequireAuth.

// TOTPSetup handles POST /api/admin/totp/setup.
func TOTPSetup(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.TOTPSecret() != "" {
			writeErr(w, http.StatusConflict, "Two-factor authentication is already enabled.")
			return
		}
		secret, err := crypto.GenerateTOTPSecret()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to generate a TOTP secret.")
			return
		}
		label := url.PathEscape("XArchive:" + cfg.AdminUsername())
		uri := "otpauth://totp/" + label + "?secret=" + secret +
			"&issuer=XArchive&algorithm=SHA1&digits=6&period=30"
		writeJSON(w, http.StatusOK, map[string]string{
			"secret":      secret,
			"otpauth_uri": uri,
		})
	})
}

// TOTPEnable handles POST /api/admin/totp/enable {secret, code}: verifies a
// code against the candidate secret, then stores it encrypted at rest.
func TOTPEnable(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.TOTPSecret() != "" {
			writeErr(w, http.StatusConflict, "Two-factor authentication is already enabled.")
			return
		}
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		secret := strings.TrimSpace(body["secret"])
		// Reject weak client-supplied secrets: at least 128 bits.
		if n, err := crypto.TOTPSecretBytes(secret); err != nil || n < 16 {
			writeErr(w, http.StatusBadRequest, "The two-factor secret is too weak; use the generated secret.")
			return
		}
		counter, valid := crypto.VerifyTOTPCounter(secret, body["code"], time.Now())
		if !valid {
			writeErr(w, http.StatusBadRequest, "The two-factor code does not match the secret.")
			return
		}
		if err := cfg.SetTOTPSecretWithCounter(secret, counter); err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to store the TOTP secret: "+err.Error())
			return
		}
		auditLog(cfg, "totp_enabled", cfg.AdminUsername())
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "totp_enabled": true})
	})
}

// TOTPDisable handles POST /api/admin/totp/disable {password} or {code}:
// either proof turns 2FA off.
func TOTPDisable(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.TOTPSecret() == "" {
			writeErr(w, http.StatusConflict, "Two-factor authentication is not enabled.")
			return
		}
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		passwordOK := body["password"] != "" &&
			crypto.CompareHashPassword(cfg.AdminPasswordHash(), body["password"])
		counter, valid := crypto.VerifyTOTPCounter(cfg.TOTPSecret(), body["code"], time.Now())
		codeOK := valid && !passwordOK && cfg.ConsumeTOTPCounter(counter)
		if !passwordOK && !codeOK {
			writeErr(w, http.StatusBadRequest, "Enter the admin password or a valid two-factor code.")
			return
		}
		if err := cfg.SetTOTPSecret(""); err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to disable two-factor authentication: "+err.Error())
			return
		}
		auditLog(cfg, "totp_disabled", cfg.AdminUsername())
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "totp_enabled": false})
	})
}
