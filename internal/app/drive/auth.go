package drive

import (
	"context"
	"errors"
	"net/http"
	"strings"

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

// HandleAuthError drops an account from the pool when err shows its OAuth token
// was revoked. Any other error is ignored so callers can log and continue.
func (p *Pool) HandleAuthError(email string, err error) {
	if email == "" || !isTokenRevoked(err) {
		return
	}
	logErr("OAuth token for account "+email+" is invalid/revoked; removing from the pool.", err)
	if rerr := p.RemoveAccount(context.Background(), email); rerr != nil {
		logErr("Failed to remove account "+email+":", rerr)
	}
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
	defer p.mu.RUnlock()
	if len(p.clients) == 0 {
		return ""
	}
	if primary := p.cfg.PrimaryDownloadAccount(); primary != "" {
		if _, ok := p.clients[primary]; ok {
			return primary
		}
	}
	if len(p.emails) > 0 {
		return p.emails[0]
	}
	return ""
}
