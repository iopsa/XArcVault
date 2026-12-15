package handlers

import (
	"context"
	"net/http"
	"strings"

	"xarchive/internal/app/config"
	"xarchive/internal/app/drive"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// OAuthCallback mirrors GET /api/auth/google/callback:
// state/cookie CSRF check, code exchange, email lookup, persist tokens,
// reload pool, respond the nonce-CSP HTML page.
func OAuthCallback(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := r.URL.Query().Get("code")
		if code == "" {
			htmlError(w, http.StatusBadRequest, "Google authorization code was not found.")
			return
		}

		// CSRF: state must match the oauth_state cookie set by /login.
		cookieState := ""
		cookieVerifier := ""
		for _, c := range r.Cookies() {
			switch c.Name {
			case "oauth_state":
				cookieState = c.Value
			case "oauth_verifier":
				cookieVerifier = c.Value
			}
		}
		state := r.URL.Query().Get("state")
		if state == "" || cookieState == "" || state != cookieState {
			htmlError(w, http.StatusBadRequest, "OAuth security verification failed.")
			return
		}
		if cookieVerifier == "" {
			htmlError(w, http.StatusBadRequest, "OAuth PKCE verification failed.")
			return
		}
		cbHost := hostHeader(r)
		cbDomain := ""
		if strings.HasSuffix(cbHost, "."+cfg.AppDomain()) {
			cbDomain = "." + cfg.AppDomain()
		}
		http.SetCookie(w, &http.Cookie{
			Name: "oauth_state", Value: "", Path: "/", Domain: cbDomain, MaxAge: -1,
		})
		http.SetCookie(w, &http.Cookie{
			Name: "oauth_verifier", Value: "", Path: "/", Domain: cbDomain, MaxAge: -1,
		})

		ctx := context.WithoutCancel(r.Context())
		conf := &oauth2.Config{
			ClientID:     cfg.ClientID(),
			ClientSecret: cfg.ClientSecret(),
			RedirectURL:  cfg.RedirectURI(),
			Endpoint:     google.Endpoint,
		}
		tokens, err := conf.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", cookieVerifier))
		if err != nil {
			renderOauthPage(w, false, escapeHTML(err.Error()), "*")
			return
		}

		if tokens.RefreshToken == "" {
			renderOauthPage(w, false, escapeHTML("Google did not return a refresh token. Remove XArchive from your Google account permissions and connect again."), "*")
			return
		}
		email := ""
		var tokenSource = conf.TokenSource(ctx, tokens)
		svc, err := newDriveService(ctx, tokenSource)
		if err == nil {
			about, aerr := svc.About.Get().Fields("user(emailAddress)").Do()
			if aerr == nil && about.User != nil {
				email = about.User.EmailAddress
			}
		}
		if email == "" {
			// Never store an account we cannot identify: it would shadow
			// other accounts under a placeholder key and report success.
			renderOauthPage(w, false, escapeHTML("Could not read the Google account email. Nothing was saved; try connecting again."), "*")
			return
		}

		clientID := cfg.ClientID()
		clientSecret := cfg.ClientSecret()
		rec := drive.TokenRecord{
			Token:        tokens.AccessToken,
			RefreshToken: tokens.RefreshToken,
			TokenURI:     "https://oauth2.googleapis.com/token",
			ClientID:     clientID,
			ClientSecret: clientSecret,
			Scopes:       []string{oauthScopeString(tokens)},
		}
		if err := pool.MutateTokens(func(data map[string]drive.TokenRecord) error {
			data[email] = rec
			return nil
		}); err != nil {
			renderOauthPage(w, false, escapeHTML("Failed to save the OAuth token: "+err.Error()), "*")
			return
		}

		if err := pool.Load(ctx); err != nil {
			renderOauthPage(w, false, escapeHTML(err.Error()), "*")
			return
		}
		renderOauthPage(w, true, "", "")
	})
}

// htmlError mirrors res.status(400).send('...') (text/html).
func htmlError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(message))
}

// renderOauthPage serves the callback HTML: success ("Drive connected.") or
// the red failure card, using a fresh nonce for the inline script
// (parity with the CSP override in the original implementation). openerTarget is the
// postMessage target origin for the success page: "*" because the admin panel
// may live on any host under the app domain, and the receiving page filters
// the sender origin itself.
func renderOauthPage(w http.ResponseWriter, success bool, message, openerTarget string) {
	nonce, err := randomHex(16)
	if err != nil {
		http.Error(w, "failed to generate page nonce", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; frame-ancestors 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if success {
		_, _ = w.Write([]byte(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Drive connected</title></head>
<body style="margin:0;background:#000;color:#cdc4ba;font-family:monospace;display:grid;place-items:center;min-height:100vh;text-align:center;">
<main style="width:min(520px,calc(100% - 32px));padding:32px;border:1px solid #514c46;box-sizing:border-box;">
<p style="font-size:12px;letter-spacing:.12em;color:#716c66;">OAUTH // COMPLETE</p>
<h1 style="margin:18px 0 10px;color:#eee8df;font-size:30px;">Drive connected.</h1>
<p style="margin:0 0 24px;color:#9a938b;line-height:1.6;">The Google Drive account is now part of the storage pool.</p>
<button id="close-btn" style="min-height:44px;padding:10px 18px;background:#cdc4ba;color:#000;border:1px solid #cdc4ba;font:inherit;cursor:pointer;">Close window</button>
</main>
<script nonce="` + nonce + `">
document.getElementById('close-btn').addEventListener('click', function () { window.close(); });
if (window.opener) window.opener.postMessage({ type: 'archive-oauth-complete' }, '` + openerTarget + `');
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

// oauthScopeString mirrors tokens.scope.split(' ') in the original Node version.
func oauthScopeString(tokens *oauth2.Token) string {
	if s, ok := tokens.Extra("scope").(string); ok {
		return s
	}
	return driveScope
}
