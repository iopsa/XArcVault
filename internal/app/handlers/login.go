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
	"sync"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/crypto"
	"xarchive/internal/app/middleware"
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

		// Audit details are capped: the username is attacker-controlled
		// and must not bloat/forge audit lines.
		auditUser := username
		if len(auditUser) > 64 {
			auditUser = auditUser[:64]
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
				auditLog(cfg, "login_failed", auditUser+" (bad TOTP code)")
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
			auditLog(cfg, "login", auditUser)
			setSessionCookie(cfg, w, r, token, 120*60)
			writeJSON(w, http.StatusOK, loginResponse{AccessToken: token, TokenType: "bearer"})
			return
		}

		auditLog(cfg, "login_failed", auditUser)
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
// usable for development. The cookie is host-only (no Domain attribute):
// sibling subdomains never receive the admin session.
func setSessionCookie(cfg *config.Config, w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     "xarchive_session",
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   middleware.IsSecureRequest(r),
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

// --- Step-up authentication -------------------------------------------------
//
// Sensitive actions (password change, OAuth credential change, backup
// export/import, TOTP enroll/disable) require fresh proof beyond the
// session cookie, so a stolen session alone cannot take over the
// account. The client sends the current admin password and/or a fresh
// TOTP code as body fields "step_up_password" / "step_up_totp", or as
// headers "X-Step-Up-Password" / "X-Step-Up-Totp" (the only option for
// the GET backup export, and preferred for import so the backup file
// itself stays untouched). Either proof suffices when TOTP is enabled;
// enrollment requires the password (no TOTP secret exists yet).
//
// Responses: missing proof -> 403 {"detail":..., "code":
// "step_up_required", "step_up_required": true} (not counted against
// the limiter, so the UI can prompt and resubmit); wrong proof -> 403
// {"detail":..., "code": "step_up_failed"}; too many wrong proofs ->
// 429 {"detail":..., "code": "step_up_rate_limited"}. A TOTP code used
// for step-up is consumed (replay-protected) even if the action then
// fails for another reason.

const (
	stepUpMaxFailures = 5
	stepUpWindow      = 15 * time.Minute
)

// stepUpLimiter is a per-IP failure limiter with reserve-before-verify
// semantics: in-flight attempts occupy slots, so parallel guessing
// cannot slip past the cap while bcrypt comparisons are running.
type stepUpLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

var globalStepUpLimiter = &stepUpLimiter{hits: map[string][]time.Time{}}

// reserve claims a slot; ok=false when the IP is already at the cap.
func (l *stepUpLimiter) reserve(ip string) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	arr := l.hits[ip]
	kept := arr[:0]
	for _, t := range arr {
		if now.Sub(t) <= stepUpWindow {
			kept = append(kept, t)
		}
	}
	if len(kept) >= stepUpMaxFailures {
		l.hits[ip] = kept
		return time.Time{}, false
	}
	l.hits[ip] = append(kept, now)
	// Opportunistic GC so the map cannot grow unboundedly.
	if len(l.hits) > 4096 {
		for k, v := range l.hits {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > stepUpWindow {
				delete(l.hits, k)
			}
		}
	}
	return now, true
}

// release returns a reserved slot after a successful proof; earlier
// failures stay recorded.
func (l *stepUpLimiter) release(ip string, slot time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	arr := l.hits[ip]
	for i, t := range arr {
		if t.Equal(slot) {
			l.hits[ip] = append(arr[:i], arr[i+1:]...)
			return
		}
	}
}

func writeStepUpErr(w http.ResponseWriter, status int, code, detail string) {
	writeJSON(w, status, map[string]interface{}{
		"detail":           detail,
		"code":             code,
		"step_up_required": code == "step_up_required",
	})
}

// verifyStepUp checks the step-up proof in body (may be nil) or headers.
// allowTOTP=false forces the password (TOTP enrollment). It writes the
// error response and returns false when proof is missing/wrong/limited.
func verifyStepUp(cfg *config.Config, w http.ResponseWriter, r *http.Request, body map[string]string, allowTOTP bool) bool {
	password := body["step_up_password"]
	if password == "" {
		password = r.Header.Get("X-Step-Up-Password")
	}
	code := ""
	if allowTOTP {
		code = body["step_up_totp"]
		if code == "" {
			code = r.Header.Get("X-Step-Up-Totp")
		}
	}
	totpUsable := allowTOTP && cfg.TOTPSecret() != ""
	if password == "" && (code == "" || !totpUsable) {
		detail := "Step-up authentication required: enter the current admin password"
		if totpUsable {
			detail += " or a two-factor code"
		}
		detail += " to confirm this action."
		writeStepUpErr(w, http.StatusForbidden, "step_up_required", detail)
		return false
	}
	ip := middleware.ClientIP(r)
	slot, ok := globalStepUpLimiter.reserve(ip)
	if !ok {
		writeStepUpErr(w, http.StatusTooManyRequests, "step_up_rate_limited",
			"Too many failed step-up attempts. Try again in 15 minutes.")
		return false
	}
	proofOK := false
	if password != "" && crypto.CompareHashPassword(cfg.AdminPasswordHash(), password) {
		proofOK = true
	}
	if !proofOK && code != "" && totpUsable {
		if counter, valid := crypto.VerifyTOTPCounter(cfg.TOTPSecret(), code, time.Now()); valid &&
			cfg.ConsumeTOTPCounter(counter) {
			proofOK = true
		}
	}
	if !proofOK {
		// The reserved slot stays as a recorded failure.
		auditLog(cfg, "step_up_failed", cfg.AdminUsername())
		writeStepUpErr(w, http.StatusForbidden, "step_up_failed",
			"Step-up authentication failed: the password or two-factor code is incorrect.")
		return false
	}
	globalStepUpLimiter.release(ip, slot)
	return true
}
