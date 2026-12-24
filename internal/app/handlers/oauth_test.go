package handlers

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"

	"golang.org/x/oauth2"
)

func TestOAuthCallbackRequiresAdminSession(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	// Planted state/verifier cookies matching the query (subdomain
	// cookie-planting injection) but no admin session.
	req := httptest.NewRequest("GET", "/api/auth/google/callback?code=attacker-code&state=planted", nil)
	req.AddCookie(&http.Cookie{Name: "oauth_state", Value: "planted"})
	req.AddCookie(&http.Cookie{Name: "oauth_verifier", Value: "planted-verifier"})
	rec := httptest.NewRecorder()
	OAuthCallback(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("callback without session: got %d, want 401", rec.Code)
	}
}

func TestOAuthCallbackRejectsUnsignedCookies(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	session, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	// Valid admin session, but state/verifier cookies are unsigned
	// (planted) — must not reach code exchange.
	req := httptest.NewRequest("GET", "/api/auth/google/callback?code=attacker-code&state=planted", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-drivestash_session", Value: session})
	req.AddCookie(&http.Cookie{Name: "oauth_state", Value: "planted"})
	req.AddCookie(&http.Cookie{Name: "oauth_verifier", Value: "planted-verifier"})
	rec := httptest.NewRecorder()
	OAuthCallback(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("callback with planted cookies: got %d (%s), want 400", rec.Code, rec.Body.String())
	}

	// Cookies signed for a different session do not verify either.
	otherSession, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	// SignAdmin may produce an identical token within the same second;
	// force a different binding by signing with a tampered token string.
	signedState := signOAuthCookie(cfg, otherSession+"x", "state", "planted", "verifier1")
	signedVerifier := signOAuthCookie(cfg, otherSession+"x", "verifier", "verifier1", "planted")
	req = httptest.NewRequest("GET", "/api/auth/google/callback?code=attacker-code&state=planted", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-drivestash_session", Value: session})
	req.AddCookie(&http.Cookie{Name: "oauth_state", Value: signedState})
	req.AddCookie(&http.Cookie{Name: "oauth_verifier", Value: signedVerifier})
	rec = httptest.NewRecorder()
	OAuthCallback(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("callback with other-session cookies: got %d, want 400", rec.Code)
	}
}

func TestOAuthLoginSetsSignedCookies(t *testing.T) {
	cfg := strongTestConfig(t)
	if err := cfg.ApplyOAuthCredentials("cid.apps.googleusercontent.com", "secret-value", "https://example.com/api/auth/google/callback"); err != nil {
		t.Fatal(err)
	}
	session, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	resetAuthLimitersForTest()
	req := httptest.NewRequest("GET", "/api/auth/google/login", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-drivestash_session", Value: session})
	// Connecting a pool account requires step-up proof.
	rec := httptest.NewRecorder()
	OAuthLogin(cfg, nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("login without step-up: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}
	req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
	rec = httptest.NewRecorder()
	OAuthLogin(cfg, nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: got %d (%s)", rec.Code, rec.Body.String())
	}
	cookies := map[string]string{}
	for _, c := range rec.Result().Cookies() {
		cookies[c.Name] = c.Value
	}
	// Non-loopback Host forces Secure, so cookies carry __Host-.
	signedState, signedVerifier := cookies["__Host-oauth_state"], cookies["__Host-oauth_verifier"]
	if signedState == "" || signedVerifier == "" {
		t.Fatalf("missing oauth cookies: %v", cookies)
	}
	rawVerifier, _, _ := strings.Cut(signedVerifier, ".")
	state, ok := verifyOAuthCookie(cfg, session, "state", signedState, rawVerifier)
	if !ok {
		t.Fatal("state cookie MAC does not verify")
	}
	verifier, ok := verifyOAuthCookie(cfg, session, "verifier", signedVerifier, state)
	if !ok || verifier != rawVerifier {
		t.Fatal("verifier cookie MAC does not verify")
	}
	// The consent URL carries the unsigned state and the S256 challenge.
	body := rec.Body.String()
	if !strings.Contains(body, url.QueryEscape(state)) && !strings.Contains(body, state) {
		t.Fatalf("consent URL missing state: %s", body)
	}
	if !strings.Contains(body, oauthChallenge(verifier)) {
		t.Fatalf("consent URL missing PKCE challenge: %s", body)
	}
	// Tampering with the verifier breaks the state MAC.
	if _, ok := verifyOAuthCookie(cfg, session, "state", signedState, rawVerifier+"x"); ok {
		t.Fatal("tampered verifier still verifies")
	}
}

func TestOAuthGrantedScopes(t *testing.T) {
	tok := &oauth2.Token{}
	tok = tok.WithExtra(map[string]interface{}{"scope": "openid https://www.googleapis.com/auth/drive"})
	scopes := oauthGrantedScopes(tok)
	if !containsScope(scopes, driveScope) {
		t.Fatalf("drive scope not detected in %v", scopes)
	}
	// Scope downgrade / absence fails closed.
	tok = (&oauth2.Token{}).WithExtra(map[string]interface{}{"scope": "https://www.googleapis.com/auth/drive.readonly"})
	if containsScope(oauthGrantedScopes(tok), driveScope) {
		t.Fatal("readonly scope accepted as drive scope")
	}
	if oauthGrantedScopes(&oauth2.Token{}) != nil {
		t.Fatal("missing scope should yield nil")
	}
}
