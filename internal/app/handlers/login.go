package handlers

import (
	"encoding/json"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/crypto"
)

// Login mirrors POST /api/auth/login: host gate,
// bcrypt compare, 120m JWT. Failure responds 400 after a 1500ms delay.
func Login(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The hostCheck middleware already limits the host to the app domain
		// or loopback; admin_domain_only additionally blocks loopback access.
		if cfg.AdminDomainOnly() && isLocalHost(hostHeader(r)) {
			writeErr(w, http.StatusForbidden, "Access denied.")
			return
		}
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		username := body["username"]
		password := body["password"]
		credentialsOk := crypto.CompareHashPassword(cfg.AdminPasswordHash(), password) &&
			username == cfg.AdminUsername()
		if os.Getenv("XARCHIVE_DEBUG") == "1" {
			log.Printf("[debug] login user=%q pwLen=%d hashSet=%v ok=%v userMatch=%v",
				username, len(password), cfg.AdminPasswordHash() != "", credentialsOk, username == cfg.AdminUsername())
		}

		if credentialsOk && cfg.TOTPSecret() != "" {
			code := body["totp_code"]
			if code == "" {
				// Two-step login: password verified, now ask for the
				// authenticator code. No session is issued yet.
				writeJSON(w, http.StatusOK, map[string]bool{"totp_required": true})
				return
			}
			counter, valid := crypto.VerifyTOTPCounter(cfg.TOTPSecret(), code, time.Now())
			if !valid || !cfg.ConsumeTOTPCounter(counter) {
				auditLog(cfg, "login_failed", username+" (bad TOTP code)")
				time.Sleep(1500 * time.Millisecond)
				writeErr(w, http.StatusBadRequest, "The two-factor code is incorrect.")
				return
			}
		}

		if credentialsOk {
			token, err := crypto.SignAdmin(cfg.SecretKey(), 120*time.Minute, cfg.SessionVersion())
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			auditLog(cfg, "login", username)
			setSessionCookie(cfg, w, r, token, 120*60)
			writeJSON(w, http.StatusOK, loginResponse{AccessToken: token, TokenType: "bearer"})
			return
		}

		auditLog(cfg, "login_failed", username)
		time.Sleep(1500 * time.Millisecond)
		writeErr(w, http.StatusBadRequest, "The username or password is incorrect.")
	})
}

type loginResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
}

// parseTextBody mirrors parseTextFields plus the Express
// json/urlencoded parsers: JSON, x-www-form-urlencoded and multipart are all
// accepted; multipart file parts are drained, never stored.
func parseTextBody(cfg *config.Config, w http.ResponseWriter, r *http.Request) (map[string]string, bool) {
	out := map[string]string{}
	ct := r.Header.Get("Content-Type")
	mt, _, _ := mime.ParseMediaType(ct)
	switch {
	case strings.HasPrefix(mt, "multipart/form-data"):
		mr, err := r.MultipartReader()
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Invalid form.")
			return nil, false
		}
		fields := 0
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				writeErr(w, http.StatusBadRequest, "Failed to read the form.")
				return nil, false
			}
			if part.FileName() == "" {
				fields++
				if fields > 20 {
					part.Close()
					writeErr(w, http.StatusBadRequest, "Failed to read the form.")
					return nil, false
				}
				val, err := io.ReadAll(io.LimitReader(part, 4096+1))
				part.Close()
				if err != nil {
					writeErr(w, http.StatusBadRequest, "Failed to read the form.")
					return nil, false
				}
				if len(val) > 4096 {
					writeErr(w, http.StatusBadRequest, "Failed to read the form.")
					return nil, false
				}
				if name := part.FormName(); name != "" {
					out[name] = string(val)
				}
			} else {
				// Files are not accepted here; drain to keep request flowing.
				_, _ = io.Copy(io.Discard, io.LimitReader(part, 64<<20))
				part.Close()
			}
		}
	case strings.HasPrefix(mt, "application/x-www-form-urlencoded"):
		data, err := io.ReadAll(io.LimitReader(r.Body, (100<<10)+1)) // express default 100kb
		if err != nil || len(data) > 100<<10 {
			writeErr(w, http.StatusBadRequest, "Terjadi kesalahan pada server.")
			return nil, false
		}
		vals, err := url.ParseQuery(string(data))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Terjadi kesalahan pada server.")
			return nil, false
		}
		for k, v := range vals {
			if len(v) > 0 {
				out[k] = v[0]
			}
		}
	case strings.HasPrefix(mt, "application/json"):
		data, err := io.ReadAll(io.LimitReader(r.Body, (100<<10)+1))
		if err != nil || len(data) > 100<<10 {
			writeErr(w, http.StatusBadRequest, "Terjadi kesalahan pada server.")
			return nil, false
		}
		var raw map[string]interface{}
		if err := json.Unmarshal(data, &raw); err != nil {
			writeErr(w, http.StatusBadRequest, "Terjadi kesalahan pada server.")
			return nil, false
		}
		for k, v := range raw {
			if s, ok := v.(string); ok {
				out[k] = s
			}
		}
	}
	return out, true
}

// setSessionCookie writes the admin session as an HttpOnly cookie so the
// panel JavaScript never handles the token. Secure is set on HTTPS requests
// (direct or via a trusted reverse proxy header); plain localhost stays
// usable for development. The cookie is scoped to the app domain when the
// request host is under it, so panel/API subdomains share the session.
func setSessionCookie(cfg *config.Config, w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	host := hostHeader(r)
	domain := ""
	if host == cfg.AppDomain() || strings.HasSuffix(host, "."+cfg.AppDomain()) {
		domain = "." + cfg.AppDomain()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "xarchive_session",
		Value:    value,
		Path:     "/",
		Domain:   domain,
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
	})
}

// Logout clears the session cookie. Idempotent and unauthenticated: clearing
// a cookie needs no proof, and the JWT itself expires on its own schedule.
func Logout(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSessionCookie(cfg, w, r, "", -1)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

// Me reports the current session so the panel can render its signed-in state
// without ever seeing the token. Route attaches RequireAuth.
func Me(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"authenticated": true,
			"username":      cfg.AdminUsername(),
		})
	})
}

// RevokeSessions handles POST /api/auth/revoke-sessions: bumps the persisted
// session version so every outstanding admin JWT (cookie or Bearer) stops
// working, including the caller's own — the panel forces a fresh login.
// Route attaches RequireAuth.
func RevokeSessions(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := cfg.BumpSessionVersion(); err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to revoke sessions: "+err.Error())
			return
		}
		auditLog(cfg, "sessions_revoked", cfg.AdminUsername())
		setSessionCookie(cfg, w, r, "", -1)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}
