package drive

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"
)

// isTokenRevoked reports whether a Drive error means the stored OAuth grant is
// dead (the user revoked access, or Google rejected the refresh token). Such an
// account can never recover on its own, so the pool drops it instead of
// retrying it forever.
func isTokenRevoked(err error) bool {
	if err == nil {
		return false
	}
	var rerr *oauth2.RetrieveError
	if errors.As(err, &rerr) {
		if rerr.ErrorCode == "invalid_grant" {
			return true
		}
		desc := strings.ToLower(rerr.ErrorDescription)
		if strings.Contains(desc, "invalid_grant") || strings.Contains(desc, "revoked") {
			return true
		}
	}
	var gerr *googleapi.Error
	if errors.As(err, &gerr) && gerr.Code == http.StatusUnauthorized {
		msg := strings.ToLower(gerr.Message)
		if strings.Contains(msg, "token has been revoked") || strings.Contains(msg, "invalid_grant") {
			return true
		}
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "invalid_grant") || strings.Contains(s, "token has been revoked")
}

// HandleAuthError records an account as needing reconnection when err shows
// its OAuth token was revoked. The account stays in the pool (and in the
// panel, with a Reconnect action) instead of silently disappearing; quota
// checks keep failing for it, so uploads already skip it. Any other error is
// ignored so callers can log and continue.
func (p *Pool) HandleAuthError(email string, err error) {
	if email == "" || !isTokenRevoked(err) {
		return
	}
	logErr("OAuth token for account "+email+" is invalid/revoked; reconnect required.", err)
	p.markHealth(email, HealthReconnectRequired,
		"Google rejected the stored grant (revoked or expired). Reconnect this account.")
	p.InvalidateQuota(email)
}

// markHealth records the last known health of one account.
func (p *Pool) markHealth(email, status, message string) {
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	if p.health == nil {
		p.health = map[string]accountHealth{}
	}
	p.health[email] = accountHealth{status: status, message: message}
}

// AccountHealth returns the last known health of one account ("ok" when no
// failure has been recorded).
func (p *Pool) AccountHealth(email string) (status, message string) {
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	if h, ok := p.health[email]; ok {
		return h.status, h.message
	}
	return HealthOK, ""
}

// AccountsNeedingReconnect counts pooled accounts with a dead OAuth grant.
func (p *Pool) AccountsNeedingReconnect() int {
	n := 0
	for _, email := range p.Emails() {
		if status, _ := p.AccountHealth(email); status == HealthReconnectRequired {
			n++
		}
	}
	return n
}

// RemoveAccount deletes one account's stored token and reloads the pool. It is
// used by the admin "Remove" action and by revoked-token detection.
func (p *Pool) RemoveAccount(ctx context.Context, email string) error {
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		for key := range data {
			if strings.EqualFold(key, email) {
				delete(data, key)
				return nil
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return p.Load(ctx)
}

// PrimaryEmail returns the email of the client PrimaryClient() would pick, so
// callers can attribute a Drive error to an account.
func (p *Pool) PrimaryEmail() string {
	p.mu.RLock()
	emails := make([]string, len(p.emails))
	copy(emails, p.emails)
	primary := p.cfg.PrimaryDownloadAccount()
	_, primaryOK := p.clients[primary]
	p.mu.RUnlock()
	if len(emails) == 0 {
		return ""
	}
	healthy := func(email string) bool {
		status, _ := p.AccountHealth(email)
		return status != HealthReconnectRequired
	}
	if primary != "" && primaryOK && healthy(primary) {
		return primary
	}
	for _, email := range emails {
		if healthy(email) {
			return email
		}
	}
	return emails[0]
}

// ClearHealth drops the recorded health of one account (fresh reconnect:
// the new grant gets a clean slate instead of the old dead-grant mark).
func (p *Pool) ClearHealth(email string) {
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	delete(p.health, email)
}

// persistingTokenSource wraps an oauth2 token source and persists any
// rotated refresh token Google returns, so rotation survives restarts
// instead of the stored (now-invalid) refresh token being reused until
// the grant dies. Persistence failure is logged loudly but does not
// fail the API call that triggered the refresh.
type persistingTokenSource struct {
	pool  *Pool
	email string
	inner oauth2.TokenSource

	mu      sync.Mutex
	current string // last refresh token known to be persisted
}

func (s *persistingTokenSource) Token() (*oauth2.Token, error) {
	tok, err := s.inner.Token()
	if err != nil || tok == nil || tok.RefreshToken == "" {
		return tok, err
	}
	s.mu.Lock()
	rotated := tok.RefreshToken != s.current
	if rotated {
		s.current = tok.RefreshToken
	}
	s.mu.Unlock()
	if rotated {
		refresh := tok.RefreshToken
		if merr := s.pool.MutateTokens(func(data map[string]TokenRecord) error {
			for key, rec := range data {
				if strings.EqualFold(key, s.email) {
					rec.RefreshToken = refresh
					data[key] = rec
					return nil
				}
			}
			// Account was removed while refreshing; do not resurrect it.
			return nil
		}); merr != nil {
			logErr("Failed to persist rotated refresh token for "+s.email+":", merr)
			// Allow a later refresh to retry persisting.
			s.mu.Lock()
			if s.current == refresh {
				s.current = ""
			}
			s.mu.Unlock()
		}
	}
	return tok, nil
}
