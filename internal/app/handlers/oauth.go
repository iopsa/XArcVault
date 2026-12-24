package handlers

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
	"drivestash/internal/app/middleware"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const driveScope = "https://www.googleapis.com/auth/drive"

// bearerTokenValue extracts a Bearer token case-insensitively
// (RFC 6750 auth-scheme), mirroring middleware extraction. An
// empty Bearer value ("Bearer " with nothing after it) yields
// "", exactly like a missing header.
func bearerTokenValue(r *http.Request) string {
	h := r.Header.Get("Authorization")
	i := strings.IndexAny(h, " \t")
	if i <= 0 || !strings.EqualFold(h[:i], "Bearer") {
		return ""
	}
	return strings.TrimSpace(h[i+1:])
}

// adminSessionToken extracts and verifies a full admin session
// (cookie or Bearer) for handlers whose route is not wrapped in
// RequireAuth — notably the OAuth callback, which Google
// redirects to. A download ticket (scope=download) or a revoked
// session never qualifies.
func adminSessionToken(cfg *config.Config, r *http.Request) (string, bool) {
	// Mirror middleware candidates: Bearer first, then cookie.
	// An empty Bearer is no candidate at all, and an
	// invalid/revoked Bearer falls back to a valid cookie
	// instead of shadowing it.
	var candidates []string
	if tok := bearerTokenValue(r); tok != "" {
		candidates = append(candidates, tok)
	}
	if v, ok := middleware.SessionCookieValue(r); ok && v != "" {
		if len(candidates) == 0 || candidates[0] != v {
			candidates = append(candidates, v)
		}
	}
	// Hoisted out of the candidate loop: one secret/version
	// read pair judges every candidate (and a rotation
	// mid-loop cannot split the verdicts).
	secretKey, sessionVersion := cfg.SecretKey(), cfg.SessionVersion()
	for _, token := range candidates {
		claims, err := crypto.Verify(secretKey, token)
		if err == nil && claims.Scope == "" && claims.Sub == "admin" &&
			claims.SessionVersion == sessionVersion && !cfg.IsTokenRevoked(claims.JTI) {
			return token, true
		}
	}
	return "", false
}

// OAuth state/verifier cookies are HMAC-signed with the server secret
// and bound to the admin session that started the flow. A cookie
// planted by a subdomain (or transplanted from another browser/session)
// therefore cannot satisfy the callback: without the secret an attacker
// cannot forge the MAC, and a flow started under a different session
// does not verify under the victim's.
//
// The expiry is embedded in the signed payload and enforced
// server-side: cookie MaxAge alone is a browser hint, and a captured
// cookie pair replayed by hand after the flow window must not verify
// just because the MAC is genuine. Format: value.expiryUnix.mac,
// where the MAC covers kind, session, value, the paired value and
// the expiry. Legacy two-part cookies (pre-expiry builds) are
// rejected; the flow is 10 minutes, so restarting it is the remedy.
const oauthCookieTTL = 600 * time.Second

func oauthCookieMAC(cfg *config.Config, sessionToken, kind, value, other string, expiry int64) string {
	sessHash := sha256.Sum256([]byte(sessionToken))
	mac := hmac.New(sha256.New, []byte(cfg.SecretKey()))
	// Piecewise writes: identical MAC input, no concatenated
	// intermediate strings.
	_, _ = mac.Write([]byte("drivestash-oauth-v2\x00"))
	_, _ = mac.Write([]byte(kind))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(sessHash[:])
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(value))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(other))
	_, _ = mac.Write([]byte{0})
	var expBuf [20]byte
	_, _ = mac.Write(strconv.AppendInt(expBuf[:0], expiry, 10))
	return hex.EncodeToString(mac.Sum(nil))
}

func signOAuthCookie(cfg *config.Config, sessionToken, kind, value, other string) string {
	return signOAuthCookieAt(cfg, sessionToken, kind, value, other, time.Now().Add(oauthCookieTTL))
}

func signOAuthCookieAt(cfg *config.Config, sessionToken, kind, value, other string, expiry time.Time) string {
	exp := expiry.Unix()
	return value + "." + strconv.FormatInt(exp, 10) + "." +
		oauthCookieMAC(cfg, sessionToken, kind, value, other, exp)
}

// verifyOAuthCookie splits a signed cookie value, checks its MAC in
// constant time, and enforces the embedded expiry (with a small
// clock-skew allowance on the not-too-far-future side, so a cookie
// minted with a forged far-future expiry cannot verify even if a
// MAC oracle existed). Returns the unsigned value.
func verifyOAuthCookie(cfg *config.Config, sessionToken, kind, signed, other string) (string, bool) {
	return verifyOAuthCookieAt(cfg, sessionToken, kind, signed, other, time.Now())
}

func verifyOAuthCookieAt(cfg *config.Config, sessionToken, kind, signed, other string, now time.Time) (string, bool) {
	parts := strings.Split(signed, ".")
	if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
		return "", false
	}
	value, macHex := parts[0], parts[2]
	expiry, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return "", false
	}
	want := oauthCookieMAC(cfg, sessionToken, kind, value, other, expiry)
	if !hmac.Equal([]byte(macHex), []byte(want)) {
		return "", false
	}
	if now.Unix() > expiry || expiry > now.Add(oauthCookieTTL+time.Minute).Unix() {
		return "", false
	}
	return value, true
}

// OAuthLogin mirrors GET /api/auth/google/login:
// requireAuth at the route level; generates a CSRF state HttpOnly cookie and
// returns the Google consent URL: {"url": ...}. The handler also
// verifies the session itself so the state can be bound to it.
// Connecting a pool account requires step-up proof via the
// X-Step-Up-Password-B64 / X-Step-Up-Totp headers (BOTH factors
// when TOTP is enabled, like backup), so a stolen session
// alone cannot add an attacker's Drive account to the pool; the
// completed connection is audit-logged in the callback.
func OAuthLogin(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if journalPendingBlock(cfg, w) {
			return
		}
		credSnap := cfg.SettingsSnapshot()
		if credSnap.ClientID == "" || credSnap.ClientSecret == "" {
			writeErr(w, http.StatusInternalServerError, "Google OAuth credentials are not configured.")
			return
		}
		if u, err := url.Parse(credSnap.RedirectURI); err != nil || u.Scheme != "https" || u.Host == "" {
			writeErr(w, http.StatusInternalServerError, "Google OAuth redirect URI is not configured correctly.")
			return
		}
		sessionToken, ok := adminSessionToken(cfg, r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "Invalid token credentials")
			return
		}
		// Domain-only gate before step-up: a loopback session
		// must not start a connect flow it could never
		// complete (the callback enforces the same gate), and
		// must not burn a TOTP code finding out. The deferred
		// proof's confirmLocked rechecks it under LockWrites,
		// covering a flip during the bcrypt compare.
		if cfg.AdminDomainOnly() && isLocalHost(hostHeader(r)) {
			writeErr(w, http.StatusForbidden, "Access denied.")
			return
		}
		// Deferred proof: verified against a snapshot now,
		// confirmed under LockWrites below — journal state,
		// session revocation/expiry, must-change flip and
		// credential generation rechecked there, TOTP
		// consumed only then. The old immediate-consume
		// verify burned the code inside the bcrypt/lock
		// queue and still minted state for a session revoked
		// (or gated) while it waited.
		proof, ok := verifyStepUpDeferred(cfg, w, r, nil, stepUpBoth)
		if !ok {
			return
		}
		unlockWrites := cfg.LockWrites()
		confirmed := proof.confirmLocked(cfg, w, r)
		unlockWrites()
		if !confirmed {
			return
		}
		state, err := randomHex(24)
		if err != nil {
			log.Printf("generating OAuth state: %s", logErrStatus(err))
			writeErr(w, http.StatusInternalServerError, "Failed to start Google sign-in.")
			return
		}
		verifier, err := randomOAuthVerifier()
		if err != nil {
			log.Printf("generating PKCE verifier: %s", logErrStatus(err))
			writeErr(w, http.StatusInternalServerError, "Failed to start Google sign-in.")
			return
		}
		// The state is bound to this browser through an HttpOnly cookie; the
		// PKCE verifier travels in a second HttpOnly cookie so the callback can
		// prove the same client started the flow. Both are HMAC-signed and
		// bound to the admin session (see oauthCookieMAC).
		secure := middleware.IsSecureRequest(r)
		http.SetCookie(w, &http.Cookie{
			Name:     middleware.HostPrefixedCookieName("oauth_state", secure),
			Value:    signOAuthCookie(cfg, sessionToken, "state", state, verifier),
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   secure,
			MaxAge:   int(oauthCookieTTL / time.Second),
		})
		http.SetCookie(w, &http.Cookie{
			Name:     middleware.HostPrefixedCookieName("oauth_verifier", secure),
			Value:    signOAuthCookie(cfg, sessionToken, "verifier", verifier, state),
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   secure,
			MaxAge:   int(oauthCookieTTL / time.Second),
		})
		conf := &oauth2.Config{
			ClientID:     credSnap.ClientID,
			ClientSecret: credSnap.ClientSecret,
			RedirectURL:  credSnap.RedirectURI,
			Endpoint:     google.Endpoint,
			Scopes:       []string{driveScope},
		}
		// Parity: access_type=offline, prompt=consent. Granted scopes are
		// NOT folded in (include_granted_scopes=false): the pool grant
		// must be Drive-only, and the callback rejects extras.
		// PKCE S256 is added so a leaked auth code cannot be exchanged without
		// the verifier held in the admin browser cookie.
		authOpts := []oauth2.AuthCodeOption{
			oauth2.AccessTypeOffline,
			oauth2.SetAuthURLParam("prompt", "consent"),
			oauth2.SetAuthURLParam("include_granted_scopes", "false"),
			oauth2.SetAuthURLParam("code_challenge", oauthChallenge(verifier)),
			oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		}
		if hint := drive.NormalizeAccountEmail(r.URL.Query().Get("login_hint")); drive.ValidAccountEmail(hint) {
			authOpts = append(authOpts, oauth2.SetAuthURLParam("login_hint", hint))
		}
		authURL := conf.AuthCodeURL(state, authOpts...)
		writeJSON(w, http.StatusOK, map[string]string{"url": authURL})
	})
}

// randomOAuthVerifier returns a PKCE code_verifier (RFC 7636): 32 random bytes
// as base64url, which lands inside the 43-128 character range.
func randomOAuthVerifier() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// oauthChallenge returns the S256 code_challenge for a verifier.
func oauthChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
