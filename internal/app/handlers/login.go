package handlers

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
	"drivestash/internal/app/middleware"
)

// Login mirrors POST /api/auth/login: host gate,
// bcrypt compare, 120m JWT. Failure responds 400 after a 1500ms delay.
func Login(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Parse the body FIRST: it can trickle in slowly, and a
		// snapshot taken before it would verify/sign against
		// credential state from before the wait — including an
		// admin_domain_only gate that was switched on while the
		// body was still arriving.
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		// One atomic auth snapshot for the whole login: host gate,
		// credential/TOTP verification and the signed session version
		// all describe the same moment. Reading the fields through
		// separate getters could verify the old password and then
		// sign with a session version bumped by the concurrent
		// credential change, minting a valid session from stale
		// proofs; signing with the snapshot version makes that
		// token dead on arrival instead.
		snap := cfg.AuthSnapshot()
		// The hostCheck middleware already limits the host to the app domain
		// or loopback; admin_domain_only additionally blocks loopback access.
		// Host classification is request-fixed: compute it once
		// instead of re-parsing the Host header at every gate
		// recheck below (the AdminDomainOnly read stays fresh).
		localHost := isLocalHost(hostHeader(r))
		domainBlocked := func() bool {
			return localHost && cfg.AdminDomainOnly()
		}
		if snap.AdminDomainOnly && localHost {
			auditLogReq(cfg, r, "login_domain_blocked", snap.AdminUsername)
			writeErr(w, http.StatusForbidden, "Access denied.")
			return
		}
		// Password-only login: a username field, if an older API
		// client still sends one, is ignored entirely.
		password := body["password"]
		// Global failure budget (all IPs, login + step-up combined):
		// reserve before the bcrypt compare so distributed guessing
		// and parallel attempts are bounded in aggregate, not just
		// per IP. Released on success / the neutral totp_required
		// prompt; kept as a recorded failure otherwise.
		clientIP := middleware.ClientIP(r)
		slot, budgetOK := globalAuthBudget.reserve(clientIP)
		if !budgetOK {
			auditLogReq(cfg, r, "login_rate_limited", "global failure budget exhausted")
			w.Header().Set("Retry-After", "900")
			writeErr(w, http.StatusTooManyRequests, "Too many failed sign-in attempts. Try again in 15 minutes.")
			return
		}
		credentialsOk := crypto.CompareHashPassword(snap.AdminPasswordHash, password)
		// XARCHIVE_DEBUG is the pre-rename spelling, still honoured.
		// Round 40 low: never log the password length, even
		// in debug -- it narrows guessing and the log does
		// not need it to show the compare ran.
		if config.TrimIdentifier(os.Getenv("DRIVESTASH_DEBUG")) == "1" || config.TrimIdentifier(os.Getenv("XARCVAULT_DEBUG")) == "1" || config.TrimIdentifier(os.Getenv("XARCHIVE_DEBUG")) == "1" {
			log.Printf("[debug] login hashSet=%v ok=%v",
				snap.AdminPasswordHash != "", credentialsOk)
		}

		// Audit under the stored admin name (kept in config for
		// compatibility); never a client-supplied value.
		auditUser := snap.AdminUsername
		if credentialsOk && domainBlocked() {
			// The gate was switched on during the bcrypt compare:
			// do not prompt for (or burn) a TOTP code, and do not
			// sign. Neutral for the failure budget.
			globalAuthBudget.release(slot)
			writeErr(w, http.StatusForbidden, "Access denied.")
			return
		}
		if credentialsOk && snap.TOTPSecret != "" {
			code := body["totp_code"]
			if code == "" {
				// Two-step login: password verified, now ask for the
				// authenticator code. No session is issued yet. The
				// prompt is neutral for every limiter/budget.
				globalAuthBudget.release(slot)
				middleware.MarkLimiterNeutral(r)
				auditLogReq(cfg, r, "login_totp_required", auditUser)
				writeJSON(w, http.StatusOK, map[string]bool{"totp_required": true})
				return
			}
			counter, valid := verifyTOTPCounterCapped(snap.TOTPSecret, code, time.Now())
			if !valid {
				auditLogReq(cfg, r, "login_failed", auditUser+" (bad TOTP code)")
				time.Sleep(1500 * time.Millisecond)
				writeErr(w, http.StatusBadRequest, "The two-factor code is incorrect.")
				return
			}
			switch cfg.ConsumeTOTPCounterResult(counter, snap.TOTPSecretHash) {
			case config.TOTPConsumed:
			case config.TOTPJournalPending:
				// Correct code, unusable server state: the replay
				// counter cannot persist while a prepared import
				// journal is pending. Distinct error, no failure
				// budget burn, limiter-neutral — the exit is a
				// restart running journal recovery, not a new code.
				globalAuthBudget.release(slot)
				middleware.MarkLimiterNeutral(r)
				auditLogReq(cfg, r, "login_journal_pending", auditUser)
				writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
					"detail": "Sign-in is temporarily unavailable: a backup import journal is pending recovery, so two-factor codes cannot be verified. Restart the server to run journal recovery, then sign in again.",
					"code":   "import_journal_pending",
				})
				return
			case config.TOTPPersistFailed:
				// Correct code, but the replay counter could
				// not be persisted (disk/config write
				// failure): a server fault, not a wrong
				// code. Answer 503 distinctly, release the
				// failure-budget slot and stay
				// limiter-neutral — burning budget here
				// would lock the admin out for a disk
				// problem, and "incorrect code" would send
				// them retrying codes that can never land.
				globalAuthBudget.release(slot)
				middleware.MarkLimiterNeutral(r)
				auditLogReq(cfg, r, "login_totp_persist_failed", auditUser)
				writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
					"detail": "Sign-in is temporarily unavailable: the two-factor replay counter could not be saved. Check the server log and disk, then sign in again.",
					"code":   "totp_persist_failed",
				})
				return
			default:
				auditLogReq(cfg, r, "login_failed", auditUser+" (bad TOTP code)")
				time.Sleep(1500 * time.Millisecond)
				writeErr(w, http.StatusBadRequest, "The two-factor code is incorrect.")
				return
			}
		}

		if credentialsOk {
			// Rehash-on-login: a stored hash above cost 12
			// (hand-edited/imported config) makes every login
			// and step-up burn seconds of bcrypt. The password
			// just verified, so replace it with a cost-10 hash
			// of the same password — once, best-effort, no
			// session bump (the password did not change).
			if cost, ok := crypto.BcryptCost(snap.AdminPasswordHash); ok && cost > 12 {
				if nh, herr := crypto.HashPassword(password); herr == nil {
					if rerr := cfg.RehashAdminPassword(snap.AdminPasswordHash, nh); rerr != nil {
						log.Printf("rehashing admin password to cost 10: %s", logErrStatus(rerr))
					}
				}
			}
			// Final gate recheck immediately before signing: the
			// domain-only setting may have been enabled while the
			// password/TOTP proofs were being verified.
			if domainBlocked() {
				globalAuthBudget.release(slot)
				writeErr(w, http.StatusForbidden, "Access denied.")
				return
			}
			// Legacy installs still on the public default password
			// (predating the persisted flag) are gated from this
			// login on; fresh installs already carry the flag.
			// Flagging is fail-closed: if the flag cannot be
			// persisted, no session is issued at all (a session
			// minted here would pass the gate on every route,
			// since the gate reads the persisted flag), and the
			// in-memory override gates any session issued by a
			// concurrent login until the password is changed.
			mustChange := snap.MustChangePassword || mustChangeOverride.Load()
			if password == config.DefaultAdminPassword {
				mustChange = true
				if !snap.MustChangePassword {
					if err := cfg.MarkMustChangePassword(); config.IsConfigWriteLanded(err) {
						// Flag landed in memory+disk; only
						// crash durability is unconfirmed.
						// That is success for this login
						// (the gate is up), not a refusal.
						log.Printf("persisting must_change_password: %s", logErrStatus(err))
					} else if err != nil {
						mustChangeOverride.Store(true)
						globalAuthBudget.release(slot)
						log.Printf("persisting must_change_password: %s", logErrStatus(err))
						auditLogReq(cfg, r, "login_must_change_persist_failed", auditUser)
						writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
							"detail":               mustChangePersistDetail(cfg),
							"code":                 "must_change_password",
							"must_change_password": true,
						})
						return
					}
				}
			} else if mustChangeOverride.Load() && !snap.MustChangePassword {
				// The default password is no longer in use (changed
				// out of band, e.g. set-password): the unpersisted
				// override is stale and must not gate forever.
				mustChangeOverride.Store(false)
				mustChange = false
			}
			globalAuthBudget.release(slot)
			token, err := crypto.SignAdmin(snap.SecretKey, 120*time.Minute, snap.SessionVersion)
			if err != nil {
				log.Printf("signing admin session: %s", logErrStatus(err))
				writeErr(w, http.StatusInternalServerError, "Failed to sign in.")
				return
			}
			// A default-password / must-change login must not earn
			// the success-IP exemption from the global failure
			// budget: the credential is public knowledge, so the
			// exemption would hand it to whoever signs in first
			// with ChangeMe.
			if !mustChange {
				recordAuthSuccessIP(clientIP)
			}
			auditLogReq(cfg, r, "login", auditUser)
			setSessionCookie(cfg, w, r, token, 120*60)
			// No access_token in the body: the session lives only in
			// the HttpOnly cookie, so XSS/log/extension leaks cannot
			// lift a portable Bearer token from the login response.
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"ok": true, "must_change_password": mustChange,
			})
			return
		}

		auditLogReq(cfg, r, "login_failed", auditUser)
		time.Sleep(1500 * time.Millisecond)
		writeErr(w, http.StatusBadRequest, "The password is incorrect.")
	})
}

// mustChangePersistDetail explains a refused default-password
// sign-in. Must-change + journal-pending is a deadlock from the
// panel alone (the password change itself is journal-blocked), so
// name the exit explicitly: restart for journal recovery first,
// then change the password (or set-password --clear-totp on the
// host if TOTP also blocks sign-in).
func mustChangePersistDetail(cfg *config.Config) string {
	if cfg.JournalPending() {
		return "The default password must be changed, but a backup import journal is pending recovery and blocks configuration changes. Restart the server to run journal recovery first, then sign in and change the password."
	}
	return "The default password must be changed, but the forced-change flag could not be saved, so sign-in was refused. Check the server log and disk, then try again."
}

// parseTextBody mirrors parseTextFields plus the Express
// json/urlencoded parsers: JSON, x-www-form-urlencoded and multipart are all
// accepted; multipart file parts are drained, never stored.
func parseTextBody(cfg *config.Config, w http.ResponseWriter, r *http.Request) (map[string]string, bool) {
	// Total body-read deadline (round 18, see body.go): these
	// bodies are tiny, so a trickling client gets
	// smallBodyReadTimeout for the whole form/JSON/multipart
	// read — file-part drains included — instead of holding the
	// handler and its limiter slot indefinitely. Cleared on
	// return so later handler work / keep-alive reads are free.
	setBodyReadDeadline(w, time.Now().Add(smallBodyReadTimeout))
	defer clearBodyReadDeadline(w)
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

// parseOptionalTextBody is parseTextBody for step-up endpoints the
// panel may call with headers only and no body at all.
func parseOptionalTextBody(cfg *config.Config, w http.ResponseWriter, r *http.Request) (map[string]string, bool) {
	if r.ContentLength == 0 {
		return map[string]string{}, true
	}
	return parseTextBody(cfg, w, r)
}

// setSessionCookie writes the admin session as an HttpOnly cookie so the
// panel JavaScript never handles the token. Secure is set on HTTPS requests
// (direct or via a trusted reverse proxy header); plain localhost stays
// usable for development. The cookie is host-only (no Domain attribute):
// sibling subdomains never receive the admin session.
//
// On Secure requests the name carries the __Host- prefix (browsers then
// enforce Secure + Path=/ + no Domain, so a sibling subdomain cannot plant
// or shadow it). Plain HTTP uses the unprefixed fallback name because
// browsers reject __Host- cookies without Secure — see
// middleware.SessionCookieName. The other variant is expired on every set
// so a stale cookie from the other scheme cannot linger as a fallback.
func setSessionCookie(cfg *config.Config, w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	secure := middleware.IsSecureRequest(r)
	http.SetCookie(w, &http.Cookie{
		Name:     middleware.SessionCookieNameFor(secure),
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
	// Expire the other-scheme variant. The __Host- expiry must itself be
	// Secure + Path=/ or browsers ignore it.
	http.SetCookie(w, &http.Cookie{
		Name:     middleware.SessionCookieNameFor(!secure),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   !secure,
	})
}

// Logout clears the session cookie and revokes the presented session
// token itself via the persisted jti denylist, so a copied Bearer/
// cookie token stops working immediately instead of living out its
// 120m TTL; other sessions are untouched. Idempotent: an absent or
// invalid token still just clears the cookie. Pre-jti tokens (issued
// before per-token revocation existed) cannot be individually
// revoked; they expire on schedule, and RevokeSessions kills them.
func Logout(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Revoke BOTH presented tokens (Bearer and cookie): revoking
		// only the Bearer-preferred one left a copied cookie token
		// valid for its remaining TTL.
		seen := map[string]bool{}
		var tokens []string
		if t := bearerTokenValue(r); t != "" {
			if !seen[t] {
				seen[t] = true
				tokens = append(tokens, t)
			}
		}
		// Both cookie name variants, read directly: revocation
		// must accept any presented token, including a plain-name
		// cookie on a secure request (SessionCookieValue rightly
		// refuses that for authentication, but refusing it here
		// would leave the copied token alive).
		for _, secure := range []bool{true, false} {
			if c, err := r.Cookie(middleware.SessionCookieNameFor(secure)); err == nil &&
				c.Value != "" && !seen[c.Value] {
				seen[c.Value] = true
				tokens = append(tokens, c.Value)
			}
		}
		revoked := false
		var revokeErr error
		entries := map[string]int64{}
		for _, token := range tokens {
			claims, err := crypto.Verify(cfg.SecretKey(), token)
			if err != nil || claims.Scope != "" || claims.Sub != "admin" || claims.JTI == "" {
				continue
			}
			entries[claims.JTI] = claims.Exp
		}
		if len(entries) > 0 {
			// One persist for the whole batch (Bearer + both
			// cookie variants), not one config rewrite each.
			if err := cfg.RevokeJTIs(entries); config.IsConfigWriteLanded(err) {
				// Revocation landed in memory+disk; only
				// crash durability is unconfirmed. The
				// token is dead now — report success.
				log.Printf("revoking session on logout: %s", logErrStatus(err))
				revoked = true
			} else if err != nil {
				revokeErr = err
			} else {
				revoked = true
			}
		}
		// Always clear the cookie, even when persisting the
		// revocation failed.
		setSessionCookie(cfg, w, r, "", -1)
		if revokeErr != nil {
			log.Printf("revoking session on logout: %s", logErrStatus(revokeErr))
			writeErr(w, http.StatusInternalServerError, "Failed to revoke the session.")
			return
		}
		if revoked {
			auditLogReq(cfg, r, "logout", cfg.AdminUsername())
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

// Me reports the current session so the panel can render its signed-in state
// without ever seeing the token. Route attaches RequireAuth.
func Me(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"authenticated":        true,
			"username":             cfg.AdminUsername(),
			"must_change_password": mustChangeEffective(cfg),
		})
	})
}

// RevokeSessions handles POST /api/auth/revoke-sessions: bumps the persisted
// session version so every outstanding admin JWT (cookie or Bearer) stops
// working, including the caller's own — the panel forces a fresh login.
// Requires step-up proof. Route attaches RequireAuth.
func RevokeSessions(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if journalPendingBlock(cfg, w) {
			return
		}
		body, ok := parseOptionalTextBody(cfg, w, r)
		if !ok {
			return
		}
		// Step-up proof (BOTH factors when TOTP is enabled, like
		// backup) verified against a snapshot BEFORE the write
		// lock (bcrypt must not stall every config writer), then
		// confirmed under the lock: journal state, credential
		// generation and session validity are rechecked there,
		// and the TOTP counter is consumed only then — so a
		// stolen session alone cannot lock the admin out, and
		// the proof cannot be separated from the bump by a
		// concurrent credential change.
		proof, ok := verifyStepUpDeferred(cfg, w, r, body, stepUpBoth)
		if !ok {
			return
		}
		unlockWrites := cfg.LockWrites()
		if !proof.confirmLockedNoConsume(cfg, w, r) {
			unlockWrites()
			return
		}
		// Counter consumption folds into the bump's single
		// persist instead of paying a separate consume rewrite.
		_, err := cfg.BumpSessionVersionWithTOTPLocked(proof.counter, proof.consume, proof.secretHash)
		unlockWrites()
		if config.IsConfigWriteLanded(err) {
			// Applied in memory+disk; only crash durability
			// unconfirmed (round 9 M2). Not a failure.
			log.Printf("revoking sessions: %s", logErrStatus(err))
			err = nil
		}
		if writeCombinedTOTPError(cfg, w, r, err) {
			return
		}
		if err != nil {
			log.Printf("revoking sessions: %s", logErrStatus(err))
			writeErr(w, http.StatusInternalServerError, "Failed to revoke sessions.")
			return
		}
		// Combined apply landed (counter consumed in its
		// persist): the deferred proof earns its exemption.
		proof.recordSuccessIP()
		auditLogReq(cfg, r, "sessions_revoked", cfg.AdminUsername())
		setSessionCookie(cfg, w, r, "", -1)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

// mustChangeOverride is the handler-level in-memory forced-change
// flag, set when a legacy ChangeMe login could not persist
// must_change_password (see Login). It gates sessions exactly like
// the persisted flag until the password is changed through settings
// (which clears it) or a non-default login proves the default is
// gone. It never clears on its own while the default is in use.
var mustChangeOverride atomic.Bool

// mustChangeEffective reports the forced-change state every handler
// must consult: the persisted flag OR the in-memory override.
func mustChangeEffective(cfg *config.Config) bool {
	return cfg.MustChangePassword() || mustChangeOverride.Load()
}

// MustChangePasswordGate blocks authenticated API routes while the
// public default password is still in use, except the routes needed
// to fix it: session probe, logout (not behind auth), and settings
// read/save (UpdateSettings itself restricts the save to a password
// change). Static/login/health never pass through here. Responses
// carry code "must_change_password" so the panel can surface it.
func MustChangePasswordGate(cfg *config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mustChangeEffective(cfg) {
			allowed := (r.Method == http.MethodGet && r.URL.Path == "/api/auth/me") ||
				(r.URL.Path == "/api/admin/settings" &&
					(r.Method == http.MethodGet || r.Method == http.MethodPost))
			if !allowed {
				writeJSON(w, http.StatusForbidden, map[string]interface{}{
					"detail":               "The default password must be changed before using the panel. Change it in Settings.",
					"code":                 "must_change_password",
					"must_change_password": true,
				})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// --- Step-up authentication -------------------------------------------------
//
// Sensitive actions (any auth/routing/pool-affecting settings change,
// OAuth credential change/validate, backup export/import, TOTP
// setup/enroll/disable, session revocation, pool account
// connect/delete) require fresh proof beyond the session
// cookie, so a stolen session alone cannot take over the account.
// The client sends the current admin password and/or a fresh TOTP
// code as body fields "step_up_password" / "step_up_totp", or as
// headers (the only option for GET/DELETE routes, and preferred
// for backup import so the backup file itself stays untouched):
// "X-Step-Up-Totp" for the code, and for the password
// "X-Step-Up-Password-B64" — standard base64 of the password's
// UTF-8 bytes — because a raw header value cannot carry a
// non-ASCII password (fetch header values are Latin-1 ByteStrings:
// a CJK/emoji password throws in the browser, and a Latin-1 one
// arrives as the wrong bytes for the UTF-8 bcrypt hash). The panel
// always sends the B64 form; the legacy raw header form is no
// longer accepted (plaintext password in header logs).
// Either proof suffices for
// most actions; backup export/import, routing/credential settings
// fields, OAuth credential change, password change and TOTP disable
// require BOTH when TOTP is enabled; enrollment requires the
// password (no TOTP secret exists yet).
//
// Responses: missing proof -> 403 {"detail":..., "code":
// "step_up_required", "step_up_required": true} (counted against no
// limiter or budget, so the UI can prompt and resubmit); wrong proof
// -> 403 {"detail":..., "code": "step_up_failed"}; too many wrong
// proofs -> 429 {"detail":..., "code": "step_up_rate_limited"}. A
// TOTP code used for step-up is consumed (replay-protected) even if
// the action then fails for another reason — except settings saves,
// where consumption is deferred into the CAS apply so a conflicted
// save does not burn the code.

const (
	stepUpMaxFailures = 5
	stepUpWindow      = 15 * time.Minute
	// Global login+step-up failure budget across all IPs: per-IP
	// limits alone do not bound distributed guessing against the
	// single admin account. Generous enough that one admin's typos
	// never trip it; an attacker who burns it locks sign-in for the
	// window, which is the deliberate trade for bounding aggregate
	// guessing (and aggregate bcrypt work).
	globalAuthMaxFailures = 40
	globalAuthWindow      = 15 * time.Minute
)

// failureBudget is a sliding-window failure counter with
// reserve-before-verify semantics: in-flight attempts occupy slots,
// so parallel guessing cannot slip past the cap while bcrypt
// comparisons are running. Success releases the caller's slot;
// earlier failures stay recorded.
type failureBudget struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   []time.Time
	// successIPs are IPs with a recent successful login/step-up:
	// exempt from the global cap so an attacker burning the budget
	// cannot lock the admin out (per-IP limits still apply).
	successIPs map[string]time.Time
}

const authSuccessIPTTL = 7 * 24 * time.Hour
const authSuccessIPCap = 1024

// authBucketKey normalises a client IP for auth bookkeeping,
// mirroring middleware's rate-limit bucketing: IPv6 clients bucket
// by /64, so rotating addresses inside one delegated prefix cannot
// mint fresh step-up buckets or dodge the success-IP exemption
// bookkeeping. IPv4 and unparseable identities bucket as themselves.
func authBucketKey(ip string) string {
	if strings.IndexByte(ip, ':') == -1 {
		// IPv4 or unparseable: bucketed as itself, no parse
		// (net.ParseIP allocates) on the common path.
		return ip
	}
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() != nil {
		return ip
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// recordAuthSuccessIP remembers ip as recently authenticated.
func recordAuthSuccessIP(ip string) {
	if ip == "" {
		return
	}
	ip = authBucketKey(ip)
	b := globalAuthBudget
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.successIPs == nil {
		b.successIPs = map[string]time.Time{}
	}
	now := time.Now()
	if len(b.successIPs) >= authSuccessIPCap {
		for k, exp := range b.successIPs {
			if now.After(exp) {
				delete(b.successIPs, k)
			}
		}
		if len(b.successIPs) >= authSuccessIPCap {
			// Evict the soonest-expiring entry.
			var oldestKey string
			var oldest time.Time
			for k, exp := range b.successIPs {
				if oldestKey == "" || exp.Before(oldest) {
					oldestKey, oldest = k, exp
				}
			}
			delete(b.successIPs, oldestKey)
		}
	}
	b.successIPs[ip] = now.Add(authSuccessIPTTL)
}

func (b *failureBudget) exemptLocked(ip string, now time.Time) bool {
	exp, ok := b.successIPs[ip]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(b.successIPs, ip)
		return false
	}
	return true
}

// reserve claims a global-budget slot for ip. IPs with a recent
// successful authentication are exempt (zero slot, always ok).
func (b *failureBudget) reserve(ip string) (time.Time, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if b.exemptLocked(authBucketKey(ip), now) {
		return time.Time{}, true
	}
	kept := b.hits[:0]
	for _, t := range b.hits {
		if now.Sub(t) <= b.window {
			kept = append(kept, t)
		}
	}
	b.hits = kept
	if len(b.hits) >= b.max {
		return time.Time{}, false
	}
	b.hits = append(b.hits, now)
	return now, true
}

func (b *failureBudget) release(slot time.Time) {
	if slot.IsZero() {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, t := range b.hits {
		if t.Equal(slot) {
			b.hits = append(b.hits[:i], b.hits[i+1:]...)
			return
		}
	}
}

func (b *failureBudget) reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hits = nil
	b.successIPs = nil
}

// globalAuthBudget is shared by login and step-up verification.
var globalAuthBudget = &failureBudget{max: globalAuthMaxFailures, window: globalAuthWindow}

const (
	// stepUpMaxBuckets caps the step-up bucket map (round 18,
	// mirroring middleware.Limiter): distinct IPs are
	// attacker-controlled, so the map must not grow without
	// bound within the failure window.
	stepUpMaxBuckets = 4096
	// stepUpFullScanInterval throttles expired-bucket reclaim
	// scans while the map is at the cap.
	stepUpFullScanInterval = time.Second
)

// stepUpLimiter is the per-IP step-up failure limiter, same
// reserve-before-verify semantics as failureBudget.
type stepUpLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
	// maxBuckets caps len(hits); <=0 means stepUpMaxBuckets.
	maxBuckets   int
	lastFullScan time.Time
}

var globalStepUpLimiter = &stepUpLimiter{hits: map[string][]time.Time{}}

// reserve claims a slot; ok=false when the IP is already at the
// failure cap, or when it is a new IP and the bucket map is full
// of live buckets (round 18). The old opportunistic GC only ran
// past 4096 buckets, rescanned the whole map on every reserve
// while over that size, and still let the map grow without bound
// within the window; now expired buckets are reclaimed in a
// throttled scan at the cap and a new IP is denied (429) rather
// than evicting a live bucket, which would let a flood flush
// recorded failures. Existing buckets are never affected.
func (l *stepUpLimiter) reserve(ip string) (time.Time, bool) {
	ip = authBucketKey(ip)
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
	if _, exists := l.hits[ip]; !exists && len(l.hits) >= l.bucketCap() {
		if now.Sub(l.lastFullScan) >= stepUpFullScanInterval {
			l.lastFullScan = now
			for k, v := range l.hits {
				if len(v) == 0 || now.Sub(v[len(v)-1]) > stepUpWindow {
					delete(l.hits, k)
				}
			}
		}
		if len(l.hits) >= l.bucketCap() {
			// All buckets live: deny the new IP rather than
			// evicting a live bucket (a flood could flush
			// recorded failures); expired buckets above are
			// reclaimed first.
			return time.Time{}, false
		}
	}
	l.hits[ip] = append(kept, now)
	return now, true
}

// bucketCap is the effective bucket-map cap.
func (l *stepUpLimiter) bucketCap() int {
	if l.maxBuckets > 0 {
		return l.maxBuckets
	}
	return stepUpMaxBuckets
}

// release returns a reserved slot after a successful proof; earlier
// failures stay recorded.
func (l *stepUpLimiter) release(ip string, slot time.Time) {
	ip = authBucketKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	arr := l.hits[ip]
	for i, t := range arr {
		if t.Equal(slot) {
			arr = append(arr[:i], arr[i+1:]...)
			// An emptied bucket is deleted at once, freeing cap
			// space instead of lingering until a reclaim scan.
			if len(arr) == 0 {
				delete(l.hits, ip)
			} else {
				l.hits[ip] = arr
			}
			return
		}
	}
}

func (l *stepUpLimiter) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hits = map[string][]time.Time{}
	l.lastFullScan = time.Time{}
}

// resetAuthLimitersForTest clears the process-global auth limiters;
// tests share one source IP and would otherwise trip each other.
func resetAuthLimitersForTest() {
	globalStepUpLimiter.reset()
	globalAuthBudget.reset()
	mustChangeOverride.Store(false)
}

func writeStepUpErr(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	if code == "step_up_required" {
		// The prompt is not a failure: route limiters must not count
		// it, or prompt+resubmit would burn the admin's budget.
		middleware.MarkLimiterNeutral(r)
	}
	writeJSON(w, status, map[string]interface{}{
		"detail":           detail,
		"code":             code,
		"step_up_required": code == "step_up_required",
	})
}

// stepUpMode selects which proofs satisfy step-up.
type stepUpMode int

const (
	// stepUpEither: password or TOTP (when enabled).
	stepUpEither stepUpMode = iota
	// stepUpPasswordOnly: enrollment, where no TOTP secret exists yet.
	stepUpPasswordOnly
	// stepUpBoth: password AND TOTP when TOTP is enabled (password
	// change, TOTP disable); password alone when it is not.
	stepUpBoth
)

// verifyStepUp checks the step-up proof in body (may be nil) or
// headers, consuming a used TOTP code immediately. allowTOTP=false
// forces the password (TOTP enrollment).
func verifyStepUp(cfg *config.Config, w http.ResponseWriter, r *http.Request, body map[string]string, allowTOTP bool) bool {
	mode := stepUpEither
	if !allowTOTP {
		mode = stepUpPasswordOnly
	}
	_, _, _, ok := verifyStepUpMode(cfg, w, r, body, mode, false)
	return ok
}

// verifyStepUpLocked is verifyStepUp for a caller already holding
// cfg.LockWrites() across verification and the apply it authorizes
// (backup export/import, TOTP enable/disable, OAuth credentials,
// account delete): the credential state cannot change between proof
// and apply, and a consumed TOTP counter goes through the Locked
// variant instead of deadlocking on writeMu.
func verifyStepUpLocked(cfg *config.Config, w http.ResponseWriter, r *http.Request, body map[string]string, allowTOTP bool) bool {
	mode := stepUpEither
	if !allowTOTP {
		mode = stepUpPasswordOnly
	}
	_, _, _, ok := verifyStepUpModeLocked(cfg, w, r, body, mode, false)
	return ok
}

// consumeDeferredStepUp consumes a TOTP counter validated earlier
// with deferTOTP, at the point the authorized action is actually
// about to proceed — so predictable failures (busy argon2 slot,
// fingerprint/validation refusal, wrong backup passphrase) never
// burn the one-time code. Caller holds LockWrites. Journal-pending
// answers distinctly and limiter-neutrally, like step-up itself.
func consumeDeferredStepUp(cfg *config.Config, w http.ResponseWriter, r *http.Request, counter int64, consume bool, secretHash string) bool {
	if !consume {
		return true
	}
	switch cfg.ConsumeTOTPCounterLockedResult(counter, secretHash) {
	case config.TOTPConsumed:
		// The deferred proof is only fully proven now (the
		// counter landed, not a replay): earn the success-IP
		// exemption here, like an immediate step-up success.
		// Recording at verify time would hand the exemption
		// to a replayed code whose consumption then refuses.
		// Callers reach here only after session/must-change
		// rechecks, but keep the must-change guard explicit:
		// a proof under the public default never earns it.
		if !mustChangeEffective(cfg) {
			recordAuthSuccessIP(middleware.ClientIP(r))
		}
		return true
	case config.TOTPJournalPending:
		middleware.MarkLimiterNeutral(r)
		auditLogReq(cfg, r, "step_up_journal_pending", cfg.AdminUsername())
		writeStepUpErr(w, r, http.StatusServiceUnavailable, "import_journal_pending",
			"A backup import journal is pending recovery, so this action is blocked. Restart the server to run journal recovery, then try again.")
		return false
	case config.TOTPPersistFailed:
		// Correct code, unpersistable replay counter: server
		// fault, not a wrong proof. 503, limiter-neutral;
		// the failure slots were already released at verify
		// time, so no budget burns either.
		middleware.MarkLimiterNeutral(r)
		auditLogReq(cfg, r, "step_up_totp_persist_failed", cfg.AdminUsername())
		writeStepUpErr(w, r, http.StatusServiceUnavailable, "totp_persist_failed",
			"Step-up authentication is temporarily unavailable: the two-factor replay counter could not be saved. Check the server log and disk, then try again.")
		return false
	default:
		auditLogReq(cfg, r, "step_up_failed", cfg.AdminUsername())
		writeStepUpErr(w, r, http.StatusForbidden, "step_up_failed",
			"Step-up authentication failed: the password or two-factor code is incorrect.")
		return false
	}
}

// stepUpProof is a step-up verification done against one
// AuthSnapshot, with TOTP consumption deferred. The pattern for
// mutating handlers (perf + race safety): verifyStepUpDeferred
// BEFORE LockWrites — the bcrypt compare must not hold the
// write lock and stall every config writer/reader — then
// proof.confirmLocked under LockWrites, which rechecks the
// journal state, that the credential generation the proof was
// verified against is still live (password hash + TOTP secret
// hash unchanged, both-factors still satisfied), and only then
// consumes the TOTP counter. A credential rotation between
// proof and confirm therefore fails closed instead of letting
// a proof against the old password authorize a mutation under
// the new one.
// stepUpProofMaxAge bounds deferred-proof freshness (round 9):
// a proof queued behind a long import/delete must not authorize
// a mutation minutes later — nor may a cancelled request mutate
// once it finally reaches the lock. 3 minutes covers argon2 +
// lock queueing on the import path.
const stepUpProofMaxAge = 3 * time.Minute

type stepUpProof struct {
	verifiedAt   time.Time
	counter      int64
	consume      bool
	secretHash   string
	passwordHash string
	mode         stepUpMode
	totpEnabled  bool
	// successIP / successEligible carry the success-IP
	// exemption the proof earns once it is fully confirmed
	// (counter consumed or the combined apply landed).
	// Deferred proofs must not record it at verify time: a
	// replayed TOTP code verifies fine and only refuses at
	// consumption, so recording early would hand the
	// exemption to a replay. successEligible is false under
	// the public default password (must-change), mirroring
	// Login and immediate step-up.
	successIP       string
	successEligible bool
}

// recordSuccessIP grants the success-IP exemption for a fully
// confirmed proof. Callers whose apply consumes the TOTP
// counter itself (settings CAS, combined *WithTOTPLocked
// mutators) call this only after that apply succeeds;
// confirmLocked/consumeDeferredStepUp cover the rest.
func (proof stepUpProof) recordSuccessIP() {
	if proof.successEligible && proof.successIP != "" {
		recordAuthSuccessIP(proof.successIP)
	}
}

// verifyStepUpDeferred verifies the proof now, consuming nothing.
func verifyStepUpDeferred(cfg *config.Config, w http.ResponseWriter, r *http.Request, body map[string]string, mode stepUpMode) (stepUpProof, bool) {
	proof, ok := verifyStepUpModeImpl(cfg, w, r, body, mode, true, false)
	if ok {
		proof.verifiedAt = time.Now()
	}
	return proof, ok
}

// confirmLocked revalidates a deferred proof under LockWrites
// and consumes its TOTP counter. Journal-pending answers 503
// (distinct, limiter-neutral), a stale credential generation
// answers step_up_failed.
func (proof stepUpProof) confirmLocked(cfg *config.Config, w http.ResponseWriter, r *http.Request) bool {
	if !proof.confirmLockedNoConsume(cfg, w, r) {
		return false
	}
	if !consumeDeferredStepUp(cfg, w, r, proof.counter, proof.consume, proof.secretHash) {
		return false
	}
	if !proof.consume {
		// Password-only deferred proof: nothing to consume,
		// so confirmation is the fully-proven point. (The
		// consume path records inside consumeDeferredStepUp,
		// once the counter actually lands.)
		proof.recordSuccessIP()
	}
	return true
}

// confirmLockedNoConsume is confirmLocked without TOTP
// consumption, for callers whose config mutator folds the
// counter into its own single persist (revoke-sessions, TOTP
// disable, OAuth credentials — see the *WithTOTPLocked config
// methods): generation + journal + session/must-change are
// rechecked here, the counter is validated and landed by the
// mutator, and writeCombinedTOTPError maps its refusal.
func (proof stepUpProof) confirmLockedNoConsume(cfg *config.Config, w http.ResponseWriter, r *http.Request) bool {
	if !proof.checkGenerationLocked(cfg, w, r) {
		return false
	}
	// Session/must-change recheck for EVERY snapshot caller,
	// BEFORE consuming the TOTP counter: a session revoked (or
	// a must-change flag flipped) while this queued for the
	// lock must refuse without burning the one-time code.
	return requireSessionStillValid(cfg, w, r)
}

// writeCombinedTOTPError maps a combined mutator's TOTP
// refusal (ErrTOTPReplay / ErrJournalPending) to the same
// responses consumeDeferredStepUp gives. Reports whether err
// was one of those (and a response was written).
func writeCombinedTOTPError(cfg *config.Config, w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case errors.Is(err, config.ErrJournalPending):
		middleware.MarkLimiterNeutral(r)
		auditLogReq(cfg, r, "step_up_journal_pending", cfg.AdminUsername())
		writeStepUpErr(w, r, http.StatusServiceUnavailable, "import_journal_pending",
			"A backup import journal is pending recovery, so this action is blocked. Restart the server to run journal recovery, then try again.")
		return true
	case errors.Is(err, config.ErrTOTPReplay):
		auditLogReq(cfg, r, "step_up_failed", cfg.AdminUsername())
		writeStepUpErr(w, r, http.StatusForbidden, "step_up_failed",
			"Step-up authentication failed: the password or two-factor code is incorrect.")
		return true
	}
	return false
}

// checkGenerationLocked is confirmLocked without TOTP
// consumption, for callers whose apply consumes the counter
// atomically itself (settings CAS: a conflict must not burn
// the code). Caller holds LockWrites.
func (proof stepUpProof) checkGenerationLocked(cfg *config.Config, w http.ResponseWriter, r *http.Request) bool {
	// Freshness + cancellation (round 9): refuse before TOTP
	// consumption when the proof aged out queueing for locks or
	// the client already went away.
	if r.Context().Err() != nil {
		middleware.MarkLimiterNeutral(r)
		writeStepUpErr(w, r, http.StatusRequestTimeout, "step_up_expired",
			"The request was cancelled before it could be applied. Nothing was changed; try again.")
		return false
	}
	if !proof.verifiedAt.IsZero() && time.Since(proof.verifiedAt) > stepUpProofMaxAge {
		auditLogReq(cfg, r, "step_up_expired", cfg.AdminUsername())
		writeStepUpErr(w, r, http.StatusForbidden, "step_up_expired",
			"Step-up authentication expired while waiting. Enter the password and code again to confirm this action.")
		return false
	}
	if journalPendingBlock(cfg, w) {
		return false
	}
	snap := cfg.AuthSnapshot()
	stale := snap.AdminPasswordHash != proof.passwordHash ||
		(proof.consume && snap.TOTPSecretHash != proof.secretHash) ||
		(proof.mode == stepUpBoth && snap.TOTPSecret != "" && !proof.consume) ||
		(proof.totpEnabled && snap.TOTPSecret == "" && proof.consume)
	if stale {
		auditLogReq(cfg, r, "step_up_failed", cfg.AdminUsername())
		writeStepUpErr(w, r, http.StatusForbidden, "step_up_failed",
			"Step-up authentication failed: the password or two-factor code is incorrect.")
		return false
	}
	return true
}

// sessionStillValid re-verifies the presented admin session
// (signature, expiry, session version, jti denylist) at call
// time. Long unlocked phases (backup decrypt/argon2) must
// recheck it under the write lock before applying: a session
// revoked/expired mid-decrypt must not install a backup.
func sessionStillValid(cfg *config.Config, r *http.Request) bool {
	_, ok := adminSessionToken(cfg, r)
	return ok
}

// requireSessionStillValid is sessionStillValid plus the
// must-change gate, writing the refusal. Caller holds
// LockWrites when the check must be atomic with the apply.
// sessionPresented reports whether the request carries a
// session token at all (Bearer or session cookie).
func sessionPresented(r *http.Request) bool {
	if bearerTokenValue(r) != "" {
		return true
	}
	_, ok := middleware.SessionCookieValue(r)
	return ok
}

func requireSessionStillValid(cfg *config.Config, w http.ResponseWriter, r *http.Request) bool {
	// Domain-only flip recheck: route auth judged the host
	// before this handler queued for LockWrites / verified
	// step-up; if admin_domain_only was switched on in that
	// window, a loopback session must not mutate (confirm-only
	// actions like clearing the audit log have no step-up, so
	// this recheck is their whole authorization). Mirrors the
	// RequireAuth domain gate. The settings save that flips
	// the gate ON does not come through here (it checks
	// sessionStillValid itself), so enabling it from loopback
	// stays possible.
	if cfg.AdminDomainOnly() && isLocalHost(hostHeader(r)) {
		writeErr(w, http.StatusForbidden, "Access denied.")
		return false
	}
	// Enforced when a session token is presented: behind
	// RequireAuth one always is, and this recheck catches its
	// revocation/expiry during the unlocked phase. A request
	// with no token at all never passed RequireAuth (direct
	// handler tests); the step-up proof remains its gate.
	if sessionPresented(r) && !sessionStillValid(cfg, r) {
		writeErr(w, http.StatusUnauthorized, "Session revoked. Sign in again.")
		return false
	}
	if mustChangeEffective(cfg) {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"detail":               "The default password must be changed before using the panel. Change it in Settings.",
			"code":                 "must_change_password",
			"must_change_password": true,
		})
		return false
	}
	return true
}

// verifyStepUpModeLocked is verifyStepUpMode under LockWrites.
func verifyStepUpModeLocked(cfg *config.Config, w http.ResponseWriter, r *http.Request, body map[string]string, mode stepUpMode, deferTOTP bool) (counter int64, consume bool, secretHash string, ok bool) {
	proof, ok := verifyStepUpModeImpl(cfg, w, r, body, mode, deferTOTP, true)
	return proof.counter, proof.consume, proof.secretHash, ok
}

// verifyStepUpMode is verifyStepUp with an explicit mode. With
// deferTOTP the TOTP code is validated but NOT consumed; the returned
// counter must be consumed atomically by the caller's apply (settings
// CAS), so a conflicted apply does not burn the one-time code.
// consume reports whether the caller still owes that consumption
// (false when the password alone satisfied an either-mode check).
func verifyStepUpMode(cfg *config.Config, w http.ResponseWriter, r *http.Request, body map[string]string, mode stepUpMode, deferTOTP bool) (counter int64, consume bool, secretHash string, ok bool) {
	proof, ok := verifyStepUpModeImpl(cfg, w, r, body, mode, deferTOTP, false)
	return proof.counter, proof.consume, proof.secretHash, ok
}

// stepUpPasswordFromHeaders returns the password proof carried in
// headers: X-Step-Up-Password-B64 (base64 of the UTF-8 bytes, what
// the panel sends — see the step-up section comment) takes
// A present-but-malformed B64 value
// (undecodable, or decoding to empty) is a wrong proof, not a
// missing one: it returns a sentinel that can never match, so the
// caller answers step_up_failed and counts the attempt instead of
// re-prompting with step_up_required forever. Unpadded and URL-safe
// spellings are accepted alongside standard padded base64.
func stepUpPasswordFromHeaders(r *http.Request) string {
	encoded := r.Header.Get("X-Step-Up-Password-B64")
	if encoded == "" {
		// Legacy raw X-Step-Up-Password is no longer accepted:
		// header-logging intermediaries would capture the admin
		// password in plaintext.
		return ""
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(encoded); err == nil && len(decoded) > 0 {
			return string(decoded)
		}
	}
	return "\x00invalid-step-up-password-b64"
}

// verifyStepUpModeImpl is verifyStepUpMode; writesLocked selects the
// ConsumeTOTPCounter variant matching the caller's lock state. The
// proof itself is verified against one atomic AuthSnapshot, so the
// password hash and TOTP secret it checks always belong to the same
// credential generation.
func verifyStepUpModeImpl(cfg *config.Config, w http.ResponseWriter, r *http.Request, body map[string]string, mode stepUpMode, deferTOTP, writesLocked bool) (stepUpProof, bool) {
	snap := cfg.AuthSnapshot()
	consumeCounter := cfg.ConsumeTOTPCounterResult
	if writesLocked {
		consumeCounter = cfg.ConsumeTOTPCounterLockedResult
	}
	password := body["step_up_password"]
	if password == "" {
		password = stepUpPasswordFromHeaders(r)
	}
	code := ""
	if mode != stepUpPasswordOnly {
		code = body["step_up_totp"]
		if code == "" {
			code = r.Header.Get("X-Step-Up-Totp")
		}
	}
	totpEnabled := snap.TOTPSecret != ""
	both := mode == stepUpBoth && totpEnabled
	missing := false
	switch {
	case both:
		missing = password == "" || code == ""
	case mode == stepUpPasswordOnly || !totpEnabled:
		missing = password == ""
	default: // either, TOTP enabled
		missing = password == "" && code == ""
	}
	if missing {
		detail := "Step-up authentication required: enter the current admin password"
		if both {
			detail += " and a two-factor code"
		} else if mode != stepUpPasswordOnly && totpEnabled {
			detail += " or a two-factor code"
		}
		detail += " to confirm this action."
		writeStepUpErr(w, r, http.StatusForbidden, "step_up_required", detail)
		return stepUpProof{}, false
	}
	ip := middleware.ClientIP(r)
	ipSlot, ipOK := globalStepUpLimiter.reserve(ip)
	if !ipOK {
		writeStepUpErr(w, r, http.StatusTooManyRequests, "step_up_rate_limited",
			"Too many failed step-up attempts. Try again in 15 minutes.")
		return stepUpProof{}, false
	}
	globalSlot, globalOK := globalAuthBudget.reserve(ip)
	if !globalOK {
		globalStepUpLimiter.release(ip, ipSlot)
		auditLogReq(cfg, r, "step_up_rate_limited", "global failure budget exhausted")
		writeStepUpErr(w, r, http.StatusTooManyRequests, "step_up_rate_limited",
			"Too many failed authentication attempts. Try again in 15 minutes.")
		return stepUpProof{}, false
	}
	journalPending := func() (stepUpProof, bool) {
		// Correct proof, unusable server state: release both
		// failure slots and answer distinctly instead of
		// step_up_failed (which would burn budget and mislead).
		globalStepUpLimiter.release(ip, ipSlot)
		globalAuthBudget.release(globalSlot)
		middleware.MarkLimiterNeutral(r)
		auditLogReq(cfg, r, "step_up_journal_pending", cfg.AdminUsername())
		writeStepUpErr(w, r, http.StatusServiceUnavailable, "import_journal_pending",
			"A backup import journal is pending recovery, so this action is blocked. Restart the server to run journal recovery, then try again.")
		return stepUpProof{}, false
	}
	fail := func() (stepUpProof, bool) {
		// Reserved slots stay as recorded failures.
		auditLogReq(cfg, r, "step_up_failed", cfg.AdminUsername())
		writeStepUpErr(w, r, http.StatusForbidden, "step_up_failed",
			"Step-up authentication failed: the password or two-factor code is incorrect.")
		return stepUpProof{}, false
	}
	// Correct proof, unpersistable replay counter: server
	// fault, not a wrong proof — release both failure slots,
	// stay limiter-neutral, answer 503 distinctly (same
	// semantics as journalPending above and Login).
	persistFailed := func() (stepUpProof, bool) {
		globalStepUpLimiter.release(ip, ipSlot)
		globalAuthBudget.release(globalSlot)
		middleware.MarkLimiterNeutral(r)
		auditLogReq(cfg, r, "step_up_totp_persist_failed", cfg.AdminUsername())
		writeStepUpErr(w, r, http.StatusServiceUnavailable, "totp_persist_failed",
			"Step-up authentication is temporarily unavailable: the two-factor replay counter could not be saved. Check the server log and disk, then try again.")
		return stepUpProof{}, false
	}
	// A step-up proof under the public default password (the
	// forced-change save itself) must not earn the success-IP
	// exemption either — see Login. Immediate successes record
	// it here; deferred proofs carry it in the proof and record
	// only once confirmed/consumed (see stepUpProof).
	successEligible := !snap.MustChangePassword && !mustChangeOverride.Load()
	recordSuccess := func() {
		if successEligible {
			recordAuthSuccessIP(ip)
		}
	}
	passwordOK := false
	if password != "" {
		passwordOK = crypto.CompareHashPassword(snap.AdminPasswordHash, password)
	}
	if both || mode == stepUpPasswordOnly || !totpEnabled {
		if !passwordOK {
			return fail()
		}
		if !both {
			globalStepUpLimiter.release(ip, ipSlot)
			globalAuthBudget.release(globalSlot)
			recordSuccess()
			return stepUpProof{passwordHash: snap.AdminPasswordHash, mode: mode, totpEnabled: totpEnabled, successIP: ip, successEligible: successEligible}, true
		}
		// Both factors: password proven, now the TOTP code. A wrong
		// password above never reaches here, so it cannot burn codes.
		ctr, valid := verifyTOTPCounterCapped(snap.TOTPSecret, code, time.Now())
		if !valid {
			return fail()
		}
		if deferTOTP {
			globalStepUpLimiter.release(ip, ipSlot)
			globalAuthBudget.release(globalSlot)
			return stepUpProof{counter: ctr, consume: true, secretHash: snap.TOTPSecretHash, passwordHash: snap.AdminPasswordHash, mode: mode, totpEnabled: totpEnabled, successIP: ip, successEligible: successEligible}, true
		}
		switch consumeCounter(ctr, snap.TOTPSecretHash) {
		case config.TOTPConsumed:
		case config.TOTPJournalPending:
			return journalPending()
		case config.TOTPPersistFailed:
			return persistFailed()
		default:
			return fail()
		}
		globalStepUpLimiter.release(ip, ipSlot)
		globalAuthBudget.release(globalSlot)
		recordSuccess()
		return stepUpProof{passwordHash: snap.AdminPasswordHash, mode: mode, totpEnabled: totpEnabled, successIP: ip, successEligible: successEligible}, true
	}
	// Either factor, TOTP enabled.
	if passwordOK {
		globalStepUpLimiter.release(ip, ipSlot)
		globalAuthBudget.release(globalSlot)
		recordSuccess()
		return stepUpProof{passwordHash: snap.AdminPasswordHash, mode: mode, totpEnabled: totpEnabled, successIP: ip, successEligible: successEligible}, true
	}
	if code != "" {
		if ctr, valid := verifyTOTPCounterCapped(snap.TOTPSecret, code, time.Now()); valid {
			if deferTOTP {
				globalStepUpLimiter.release(ip, ipSlot)
				globalAuthBudget.release(globalSlot)
				return stepUpProof{counter: ctr, consume: true, secretHash: snap.TOTPSecretHash, passwordHash: snap.AdminPasswordHash, mode: mode, totpEnabled: totpEnabled, successIP: ip, successEligible: successEligible}, true
			}
			switch consumeCounter(ctr, snap.TOTPSecretHash) {
			case config.TOTPConsumed:
				globalStepUpLimiter.release(ip, ipSlot)
				globalAuthBudget.release(globalSlot)
				// TOTP-only success earns the exemption
				// exactly like a password success.
				recordSuccess()
				return stepUpProof{passwordHash: snap.AdminPasswordHash, mode: mode, totpEnabled: totpEnabled, successIP: ip, successEligible: successEligible}, true
			case config.TOTPJournalPending:
				return journalPending()
			case config.TOTPPersistFailed:
				return persistFailed()
			}
		}
	}
	return fail()
}
