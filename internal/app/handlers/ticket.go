package handlers

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/crypto"
)

// DownloadTicket mirrors POST /api/download/:file_id/ticket:
// a 60s JWT bound to this single file (scope=download, fileId).
// The ticket also carries the issuing session's version (sv) and
// jti, so it dies with that session: logout denylists the jti,
// and revoke-sessions / password change / TOTP changes bump sv.
// RequireDownloadAuth enforces both. (crypto.SignDownloadTicket
// has no sv/jti parameters, so the ticket is signed here with the
// same HS256 shape crypto.Verify accepts.)
func DownloadTicket(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileID := r.PathValue("file_id")
		if !isValidDriveID(fileID) {
			writeErr(w, http.StatusBadRequest, "Invalid file_id.")
			return
		}
		if fileID == cfg.RootFolderID() {
			writeErr(w, http.StatusForbidden, "The archive root folder cannot be downloaded.")
			return
		}
		snap := cfg.AuthSnapshot()
		// Fail closed (L10): a ticket must be bound to an identified
		// issuing session (jti), so logout/revocation kills it. If the
		// session cannot be identified — no/invalid admin token, an
		// unverifiable token, or a legacy token without a jti — refuse
		// instead of issuing an unbound ticket that would survive
		// logout. The route attaches RequireAuth, so this only fires
		// when that guarantee is somehow not met.
		token, ok := adminSessionToken(cfg, r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "Authentication required.")
			return
		}
		claims, err := crypto.Verify(snap.SecretKey, token)
		if err != nil || claims.JTI == "" {
			writeErr(w, http.StatusUnauthorized, "Authentication required.")
			return
		}
		sessionJTI := claims.JTI
		ticket, err := signDownloadTicket(snap.SecretKey, fileID, snap.SessionVersion, sessionJTI, 60*time.Second)
		if err != nil {
			log.Printf("Failed to sign download ticket: %v", err)
			writeErr(w, http.StatusInternalServerError, "Failed to create the download ticket.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"ticket": ticket})
	})
}

// signDownloadTicket builds an HS256 JWT with the download scope,
// file binding, session version and (when known) the issuing
// session's jti.
func signDownloadTicket(secret, fileID string, sessionVersion int64, sessionJTI string, ttl time.Duration) (string, error) {
	if sessionJTI == "" {
		// An unbound ticket survives logout; never mint one.
		return "", errors.New("download ticket requires a session jti")
	}
	now := time.Now()
	header, err := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	claims := map[string]interface{}{
		"sub":    "admin",
		"scope":  "download",
		"fileId": fileID,
		"sv":     sessionVersion,
		"iat":    now.Unix(),
		"exp":    now.Add(ttl).Unix(),
	}
	claims["jti"] = sessionJTI
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(header) + "." + enc.EncodeToString(payload)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signing))
	return signing + "." + enc.EncodeToString(mac.Sum(nil)), nil
}
