package handlers

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/drive"
	"drivestash/internal/app/middleware"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// OAuthCallback mirrors GET /api/auth/google/callback:
// admin-session check, signed state/cookie CSRF check, code exchange,
// granted-scope verification, email lookup, persist tokens, reload
// pool, respond the nonce-CSP HTML page. The route is not wrapped in
// RequireAuth (Google redirects here), so the handler verifies the
// admin session itself: without it, anyone holding a Google auth code
// plus planted state/verifier cookies could inject their Drive account
// into the pool through the admin's browser.
func OAuthCallback(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sessionToken, ok := adminSessionToken(cfg, r)
		if !ok {
			htmlError(w, http.StatusUnauthorized,
				"Sign in to the admin panel first, then connect the Drive account again.")
			return
		}
		// This route bypasses MustChangePasswordGate (Google
		// redirects here, no RequireAuth wrapper), so check
		// explicitly: a default-password session must not connect
		// a Drive account. Re-checked under the write lock before
		// the grant is stored.
		if mustChangeEffective(cfg) {
			htmlError(w, http.StatusForbidden,
				"The default password must be changed before connecting a Drive account. Change it in Settings, then connect again.")
			return
		}
		// Domain-only gate: this route bypasses RequireAuth
		// (and its domain check), so enforce it here — a
		// loopback session started before the gate was
		// switched on must not complete a connect. Checked
		// before the code exchange (no grant is minted for a
		// refused callback) and again under LockWrites
		// before the grant is stored.
		if cfg.AdminDomainOnly() && isLocalHost(hostHeader(r)) {
			htmlError(w, http.StatusForbidden,
				"Access denied. Connect the Drive account from the panel domain.")
			return
		}
		if cfg.JournalPending() {
			// Storing a grant now would be rolled back (or a
			// revoked grant resurrected) by journal recovery
			// at the next restart.
			htmlError(w, http.StatusServiceUnavailable,
				"A backup import journal is still pending recovery. Restart the server to run journal recovery, then connect the Drive account again.")
			return
		}
		if errParam := r.URL.Query().Get("error"); errParam != "" {
			renderOauthPage(w, false, escapeHTML("Google authorization was not completed ("+errParam+")."))
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			htmlError(w, http.StatusBadRequest, "Google authorization code was not found.")
			return
		}

		// CSRF: state must match the signed oauth_state cookie set by
		// /login, and both cookies must carry a valid MAC bound to
		// this admin session. The verifier is needed to check the
		// state MAC and vice versa, so split both first, then verify.
		// __Host--prefixed on Secure requests, plain fallback on HTTP
		// (middleware.CookieValue prefers the host-locked form).
		signedState, _ := middleware.CookieValue(r, "oauth_state")
		signedVerifier, _ := middleware.CookieValue(r, "oauth_verifier")
		rawVerifier, _, _ := strings.Cut(signedVerifier, ".")
		cookieState, stateOK := verifyOAuthCookie(cfg, sessionToken, "state", signedState, rawVerifier)
		cookieVerifier, verifierOK := verifyOAuthCookie(cfg, sessionToken, "verifier", signedVerifier, cookieState)
		state := r.URL.Query().Get("state")
		if !stateOK || !verifierOK || state == "" ||
			subtle.ConstantTimeCompare([]byte(state), []byte(cookieState)) != 1 {
			htmlError(w, http.StatusBadRequest, "OAuth security verification failed.")
			return
		}
		// Clear both name variants; the __Host- expiry must itself be
		// Secure + Path=/ or browsers ignore it.
		for _, base := range []string{"oauth_state", "oauth_verifier"} {
			for _, secure := range []bool{true, false} {
				http.SetCookie(w, &http.Cookie{
					Name: middleware.HostPrefixedCookieName(base, secure), Value: "", Path: "/",
					MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure,
				})
			}
		}

		ctx, cancel := context.WithTimeout(drive.WithOAuthHTTPClient(context.WithoutCancel(r.Context())), 60*time.Second)
		defer cancel()
		// Snapshot the OAuth credentials atomically: the exchange,
		// the stored record and the pre-save re-check below must all
		// describe the same client, never a mix of old/new values
		// from separate getters.
		credSnap := cfg.SettingsSnapshot()
		conf := &oauth2.Config{
			ClientID:     credSnap.ClientID,
			ClientSecret: credSnap.ClientSecret,
			RedirectURL:  credSnap.RedirectURI,
			Endpoint:     google.Endpoint,
		}
		tokens, err := conf.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", cookieVerifier))
		if err != nil {
			renderOauthPage(w, false, escapeHTML(err.Error()))
			return
		}

		// The granted scope must actually include full Drive access; a
		// consent downgrade (or a token minted for another scope) must
		// not enter the pool. Missing scope information fails closed.
		scopes := oauthGrantedScopes(tokens)
		if msg := grantedScopesError(scopes); msg != "" {
			renderOauthPage(w, false, escapeHTML(msg))
			return
		}
		if tokens.RefreshToken == "" {
			renderOauthPage(w, false, escapeHTML("Google did not return a refresh token. Remove DriveStash from your Google account permissions and connect again."))
			return
		}
		email := ""
		var tokenSource = conf.TokenSource(drive.OAuthHTTPContext(), tokens)
		svc, err := newDriveService(ctx, tokenSource)
		if err == nil {
			about, aerr := svc.About.Get().Fields("user(emailAddress)").Context(ctx).Do()
			if aerr == nil && about.User != nil {
				email = about.User.EmailAddress
			}
		}
		if email == "" {
			// Never store an account we cannot identify: it would shadow
			// other accounts under a placeholder key and report success.
			renderOauthPage(w, false, escapeHTML("Could not read the Google account email. Nothing was saved; try connecting again."))
			return
		}

		email = drive.NormalizeAccountEmail(email)
		rec := drive.TokenRecord{
			Token:        tokens.AccessToken,
			RefreshToken: tokens.RefreshToken,
			TokenURI:     "https://oauth2.googleapis.com/token",
			ClientID:     credSnap.ClientID,
			ClientSecret: credSnap.ClientSecret,
			Scopes:       scopes,
		}
		// Re-verify before saving, under the config write lock (held
		// across the check and MutateTokens, lock order writeMu ->
		// tokenMu): the exchange took seconds, during which the
		// admin session may have been revoked (password change,
		// revoke-sessions, backup import) or the OAuth credentials
		// rotated. Saving then would inject an account authorized
		// under a dead session, or store a grant minted for the old
		// client under the new client's identity. The session token
		// must be the very one that started the callback, still at
		// the current session version and not denylisted.
		// accountGrantMu before LockWrites (same order as
		// DeleteAccount): grant store serializes against
		// delete capture+revoke without holding the write
		// lock across the revoke network call.
		accountGrantMu.Lock()
		if grantTokenRecentlyRevoked(rec.RefreshToken, rec.Token) {
			// The exchange returned a token a concurrent
			// account deletion just revoked (Google reissues
			// the same refresh token for a still-live grant):
			// storing it would pool a dead grant and report
			// success. Refuse; a fresh connect mints a new
			// token now that the old grant is gone.
			accountGrantMu.Unlock()
			renderOauthPage(w, false, escapeHTML("This account was just removed and its grant revoked while connecting. Connect the Drive account again. Nothing was saved."))
			return
		}
		unlockWrites := cfg.LockWrites()
		if cfg.JournalPending() {
			// Marked while the exchange ran / this waited for
			// the lock: storing the grant now would be rolled
			// back by journal recovery at restart.
			unlockWrites()
			accountGrantMu.Unlock()
			htmlError(w, http.StatusServiceUnavailable,
				"A backup import journal is still pending recovery. Restart the server to run journal recovery, then connect the Drive account again. Nothing was saved.")
			return
		}
		if mustChangeEffective(cfg) {
			unlockWrites()
			accountGrantMu.Unlock()
			htmlError(w, http.StatusForbidden,
				"The default password must be changed before connecting a Drive account. Nothing was saved.")
			return
		}
		if cfg.AdminDomainOnly() && isLocalHost(hostHeader(r)) {
			// Gate flipped on while the exchange ran: the
			// loopback session cannot complete the connect.
			unlockWrites()
			accountGrantMu.Unlock()
			htmlError(w, http.StatusForbidden,
				"Access denied. Connect the Drive account from the panel domain. Nothing was saved.")
			return
		}
		currentToken, sessionOK := adminSessionToken(cfg, r)
		if !sessionOK || currentToken != sessionToken {
			unlockWrites()
			accountGrantMu.Unlock()
			renderOauthPage(w, false, escapeHTML("Your admin session changed while connecting. Sign in again and reconnect the Drive account. Nothing was saved."))
			return
		}
		if now := cfg.SettingsSnapshot(); now.ClientID != credSnap.ClientID ||
			now.ClientSecret != credSnap.ClientSecret || now.RedirectURI != credSnap.RedirectURI {
			unlockWrites()
			accountGrantMu.Unlock()
			renderOauthPage(w, false, escapeHTML("The OAuth credentials changed while connecting. Connect the Drive account again. Nothing was saved."))
			return
		}
		err = pool.MutateTokens(func(data map[string]drive.TokenRecord) error {
			// One canonical key per account: drop every
			// case/whitespace-variant duplicate from older
			// stores, so no stale spelling survives the
			// reconnect for Load to pool.
			for key := range data {
				if key != email && drive.NormalizeAccountEmail(key) == email {
					delete(data, key)
				}
			}
			data[email] = rec
			return nil
		})
		unlockWrites()
		accountGrantMu.Unlock()
		if err != nil {
			renderOauthPage(w, false, escapeHTML("Failed to save the OAuth token: "+err.Error()))
			return
		}

		// A reconnected account starts with a clean health slate
		// once the new grant is actually pooled. Audit even when
		// the reload fails (the grant IS stored), but only clear
		// health on success: clearing while the old dead client
		// is still pooled whitewashes it until the next probe.
		// The eventual successful Load (dirty retry) clears the
		// sticky mark itself via the grant-identity change.
		loadErr := reloadPoolAfterMutation(r.Context(), pool)
		if loadErr == nil || errors.Is(loadErr, drive.ErrPoolLoadDegraded) {
			// Degraded still swapped the snapshot in (some OTHER
			// account/file is broken; reloadDirty stays set for
			// the retry), so this grant is pooled.
			pool.ClearHealth(email)
		}
		if loadErr != nil && !errors.Is(loadErr, drive.ErrPoolLoadDegraded) {
			auditLog(cfg, "account_connected", email+" (pool reload failed)")
			renderOauthPage(w, false, escapeHTML(loadErr.Error()))
			return
		}
		// Degraded success must be visible to the caller, not
		// only the server log (like DeleteAccount): this
		// account IS pooled, but another account failed to
		// load and a reload retry is pending. The warning
		// rides the success page and its postMessage payload
		// (pool_reload_degraded + warning) so the panel can
		// toast it after the popup closes.
		_, degraded := poolReloadOutcome(loadErr, pool)
		if degraded {
			auditLog(cfg, "account_connected", email+" (pool reload degraded)")
			renderOauthPageWithWarning(w, true, "", poolReloadDegradedWarning)
			return
		}
		auditLog(cfg, "account_connected", email)
		renderOauthPage(w, true, "")
	})
}

// htmlError mirrors res.status(400).send('...') (text/html).
func htmlError(w http.ResponseWriter, status int, message string) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(jsonWriteTimeout))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(message))
}

// renderOauthPage serves the callback HTML: success ("Drive connected.") or
// the red failure card, using a fresh nonce for the inline script
// (parity with the CSP override in the original implementation).
//
// The success page postMessages the opener with target origin "*":
// the admin panel may live on any host under the app domain (split
// panel/auth/backend origins), so no single origin can be named
// here, and an empty target would silently drop the message. The
// payload carries no secret (a bare {type}, plus
// pool_reload_degraded/warning on a degraded success), and the
// receiving panel filters event.origin against its configured
// origins itself.
func renderOauthPage(w http.ResponseWriter, success bool, message string) {
	renderOauthPageWithWarning(w, success, message, "")
}

// renderOauthPageWithWarning is renderOauthPage plus a
// degraded-reload warning on the success card: shown in the
// popup and included in the postMessage payload as
// pool_reload_degraded/warning, mirroring DeleteAccount's JSON.
func renderOauthPageWithWarning(w http.ResponseWriter, success bool, message, warning string) {
	nonce, err := randomHex(16)
	if err != nil {
		http.Error(w, "failed to generate page nonce", http.StatusInternalServerError)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(jsonWriteTimeout))
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; frame-ancestors 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if success {
		warningHTML := ""
		postMessage := `{ type: 'archive-oauth-complete' }`
		if warning != "" {
			warningHTML = `<p style="margin:0 0 24px;color:#d8a24a;line-height:1.6;">` +
				escapeHTML(warning) + `</p>`
			// JSON-encode the payload so the warning text can
			// never break out of the script block.
			payload, merr := json.Marshal(map[string]interface{}{
				"type":                 "archive-oauth-complete",
				"pool_reload_degraded": true,
				"warning":              warning,
			})
			if merr == nil {
				postMessage = string(payload)
			}
		}
		_, _ = w.Write([]byte(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Drive connected</title></head>
<body style="margin:0;background:#000;color:#cdc4ba;font-family:monospace;display:grid;place-items:center;min-height:100vh;text-align:center;">
<main style="width:min(520px,calc(100% - 32px));padding:32px;border:1px solid #514c46;box-sizing:border-box;">
<p style="font-size:12px;letter-spacing:.12em;color:#716c66;">OAUTH // COMPLETE</p>
<h1 style="margin:18px 0 10px;color:#eee8df;font-size:30px;">Drive connected.</h1>
<p style="margin:0 0 24px;color:#9a938b;line-height:1.6;">The Google Drive account is now part of the storage pool.</p>
` + warningHTML + `
<button id="close-btn" style="min-height:44px;padding:10px 18px;background:#cdc4ba;color:#000;border:1px solid #cdc4ba;font:inherit;cursor:pointer;">Close window</button>
</main>
<script nonce="` + nonce + `">
document.getElementById('close-btn').addEventListener('click', function () { window.close(); });
if (window.opener) window.opener.postMessage(` + postMessage + `, '*');
window.setTimeout(function () { window.close(); }, 700);
</script></body></html>`))
		return
	}
	_, _ = w.Write([]byte(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connection failed</title></head>
<body style="margin:0;background:#000;color:#cdc4ba;font-family:monospace;display:grid;place-items:center;min-height:100vh;text-align:center;">
<main style="width:min(520px,calc(100% - 32px));padding:32px;border:1px solid #75423e;box-sizing:border-box;">
<p style="font-size:12px;letter-spacing:.12em;color:#d36a62;">OAUTH // FAILED</p>
<h1 style="margin:18px 0 10px;color:#eee8df;font-size:30px;">Connection failed.</h1>
<p style="margin:0;color:#d36a62;line-height:1.6;">` + message + `</p>
</main></body></html>`))
}

// oauthGrantedScopes splits the token response's scope field. Absent
// or non-string scope yields nil (fail closed at the caller).
func oauthGrantedScopes(tokens *oauth2.Token) []string {
	s, ok := tokens.Extra("scope").(string)
	if !ok {
		return nil
	}
	return strings.Fields(s)
}

// grantedScopesError returns "" only for exactly the Drive scope:
// missing Drive fails closed, and any extra non-Drive scope (e.g.
// previously granted scopes folded in by Google) is rejected
// instead of pooling a broader grant than this app requests.
func grantedScopesError(scopes []string) string {
	if !containsScope(scopes, driveScope) {
		return "Google did not grant the required Drive scope. Nothing was saved; connect again and approve Drive access."
	}
	for _, scope := range scopes {
		if scope != driveScope {
			return "Google granted scopes beyond Drive access. Nothing was saved; remove DriveStash from your Google account permissions and connect again."
		}
	}
	return ""
}

func containsScope(scopes []string, want string) bool {
	for _, s := range scopes {
		if s == want {
			return true
		}
	}
	return false
}
