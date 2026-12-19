package handlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"xarcvault/internal/app/config"
)

// googleTokenURL is a var so tests can point the probe at a local
// server; production always uses Google's token endpoint.
var googleTokenURL = "https://oauth2.googleapis.com/token"

// oauthCheck is one automatic check reported to the setup wizard.
type oauthCheck struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// oauthValidateResponse is the POST /api/admin/oauth/validate payload. It never
// includes the client secret.
type oauthValidateResponse struct {
	Valid  bool         `json:"valid"`
	Checks []oauthCheck `json:"checks"`
}

// ValidateOAuth mirrors the setup wizard's credential check: format checks
// plus a live probe against Google's token endpoint. It never stores anything
// and never returns the client secret. Step-up proof is required: the
// probe sends a client secret to Google, so a stolen session alone
// must not be able to use it as a credential oracle.
func ValidateOAuth(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if journalPendingBlock(cfg, w) {
			return
		}
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		// Deferred proof, confirmed under LockWrites:
		// journal state, session revocation/expiry,
		// must-change flip and credential generation are
		// rechecked there and the TOTP counter consumed
		// only then — a session revoked (or gated) during
		// the bcrypt compare neither burns the code nor
		// reaches the credential-oracle probe below. The
		// lock is released before the probe network call.
		proof, ok := verifyStepUpDeferred(cfg, w, r, body, stepUpBoth)
		if !ok {
			return
		}
		// Format checks run BEFORE confirmLocked consumes the
		// TOTP counter: a malformed client ID/secret/URI is a
		// predictable refusal and must not burn the one-time
		// code. Step-up presence is still required first (the
		// deferred proof above), and the credential-oracle
		// probe below still runs only after confirmation.
		clientID := config.TrimIdentifier(body["client_id"])
		clientSecret := body["client_secret"]
		redirectURI := config.TrimIdentifier(body["redirect_uri"])

		checks := make([]oauthCheck, 0, 4)
		add := func(name string, ok bool, message string) {
			checks = append(checks, oauthCheck{Name: name, OK: ok, Message: message})
		}

		idOK := config.ValidGoogleClientID(clientID)
		if idOK {
			add("client_id_format", true, "Client ID looks like a Google OAuth client ID.")
		} else {
			add("client_id_format", false, "Client ID must end with .apps.googleusercontent.com.")
		}

		secretOK := clientSecret != "" && len(clientSecret) <= 256
		if secretOK {
			add("client_secret_format", true, "Client secret is present.")
		} else {
			add("client_secret_format", false, "Client secret is required (max 256 characters).")
		}

		canonURI, canonErr := config.CanonicalRedirectURL(redirectURI)
		uriOK := canonErr == nil && canonURI != ""
		if uriOK {
			redirectURI = canonURI
		}
		if uriOK {
			add("redirect_uri_format", true, "Redirect URI is a valid HTTPS address.")
		} else {
			add("redirect_uri_format", false, "Redirect URI must be a valid HTTPS address (http is allowed only for localhost).")
		}

		valid := idOK && secretOK && uriOK
		if valid {
			unlockWrites := cfg.LockWrites()
			confirmed := proof.confirmLocked(cfg, w, r)
			unlockWrites()
			if !confirmed {
				return
			}
			// Bounded by the request context (client
			// disconnect cancels the probe) plus a hard
			// timeout, so a hung Google endpoint cannot pin
			// the handler past the client's patience.
			probeCtx, cancelProbe := context.WithTimeout(r.Context(), 10*time.Second)
			probeOK, probeMsg := probeGoogleCredentials(probeCtx, clientID, clientSecret, redirectURI)
			cancelProbe()
			add("google_credentials", probeOK, probeMsg)
			valid = probeOK
		} else {
			add("google_credentials", false, "Skipped because the format checks failed.")
		}

		writeJSON(w, http.StatusOK, oauthValidateResponse{Valid: valid, Checks: checks})
	})
}

// probeGoogleCredentials asks Google's token endpoint whether the client
// credentials work. It sends an authorization_code request with a bogus code:
// Google authenticates the client first, so invalid_client means the
// credentials are wrong, while invalid_grant means they are valid and only the
// fake code was rejected. The probe is a single request and stores nothing.
//
// Redirects are never followed: the form body carries the client
// secret, and Go's default redirect handling would resend that
// body to whatever host a 3xx named (a compromised/misconfigured
// endpoint or a test URL pointing elsewhere). ErrUseLastResponse
// hands the 3xx itself to classifyProbeResult, which reports it
// as a failure. ctx bounds the whole exchange (caller sets the
// timeout; the client timeout is a second belt).
func probeGoogleCredentials(ctx context.Context, clientID, clientSecret, redirectURI string) (bool, string) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", "xarcvault-setup-validation")
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)

	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, googleTokenURL,
		strings.NewReader(form.Encode()))
	if err != nil {
		return false, "Could not reach Google: " + err.Error()
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return false, "Could not reach Google: " + err.Error()
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))

	var parsed struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(data, &parsed)
	return classifyProbeResult(resp.StatusCode, parsed.Error, parsed.Description)
}

// classifyProbeResult maps the token endpoint's answer to a verdict.
// Success is only: a 2xx with no error field, or the known
// invalid_grant answer to the bogus code (Google authenticated the
// client, then rejected the code). A non-2xx with no/unknown error —
// a 5xx HTML page, a proxy error, an unrecognized code — is a
// FAILURE, never "accepted": previously any body without an "error"
// field (including a 500) reported valid credentials.
func classifyProbeResult(status int, probeErr, description string) (bool, string) {
	switch probeErr {
	case "":
		if status >= 200 && status < 300 {
			return true, "Google accepted the client credentials."
		}
		return false, "Google's token endpoint answered HTTP " + strconv.Itoa(status) + " without confirming the credentials; try again."
	case "invalid_grant":
		return true, "Google accepted the client credentials (the test code was rejected as expected)."
	case "invalid_client":
		return false, "Google rejected the client ID or client secret."
	case "redirect_uri_mismatch":
		return false, "Google accepted the credentials but the redirect URI is not registered for this client."
	case "unauthorized_client":
		return false, "This client ID is not a Web application client."
	case "invalid_request":
		return false, "Google rejected the request: " + description
	default:
		return false, "Google rejected the credentials: " + probeErr
	}
}
