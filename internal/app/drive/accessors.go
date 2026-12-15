package drive

import (
	"context"
	"sort"
	"time"

	gdrive "google.golang.org/api/drive/v3"
)

// Size returns how many accounts are pooled.
func (p *Pool) Size() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.clients)
}

// Emails returns the pool emails in insertion order.
func (p *Pool) Emails() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]string, len(p.emails))
	copy(out, p.emails)
	return out
}

// OAuthEmailSet returns which pool emails are OAuth2 (removable) accounts.
func (p *Pool) OAuthEmailSet() map[string]bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make(map[string]bool, len(p.oauthSet))
	for k, v := range p.oauthSet {
		out[k] = v
	}
	return out
}

// ClientByEmail returns one pooled client.
func (p *Pool) ClientByEmail(email string) *gdrive.Service {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.clients[email]
}

// getPrimary returns the client for PRIMARY_DOWNLOAD_ACCOUNT or the first
// pooled client (mirrors getPrimaryClient()); error when the pool is empty.
func (p *Pool) getPrimary() (*gdrive.Service, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.clients) == 0 {
		return nil, ErrNoAccounts
	}
	healthy := func(email string) bool {
		status, _ := p.AccountHealth(email)
		return status != HealthReconnectRequired
	}
	if primary := p.cfg.PrimaryDownloadAccount(); primary != "" {
		if svc, ok := p.clients[primary]; ok && healthy(primary) {
			return svc, nil
		}
	}
	// First healthy account in insertion order (service accounts first);
	// a dead-grant account is only used when nothing else exists.
	for _, email := range p.emails {
		if healthy(email) {
			return p.clients[email], nil
		}
	}
	if len(p.emails) > 0 {
		return p.clients[p.emails[0]], nil
	}
	return nil, ErrNoAccounts
}

// PrimaryClient is the exported wrapper.
func (p *Pool) PrimaryClient() (*gdrive.Service, error) { return p.getPrimary() }

// orderedEmails returns pool emails, primary account first (the ordering used
// by findFileInPool in the original Node version).
func (p *Pool) orderedEmails() []string {
	emails := p.Emails()
	primary := p.cfg.PrimaryDownloadAccount()
	sort.SliceStable(emails, func(i, j int) bool {
		pi, pj := emails[i] == primary, emails[j] == primary
		if pi != pj {
			return pi // primary first
		}
		return false
	})
	return emails
}

// ReloadThrottled mirrors refreshDrivePoolThrottled() (60s cooldown).
func (p *Pool) ReloadThrottled(ctx context.Context) bool {
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()
	if time.Since(p.lastRefresh) < refreshCooldown {
		return false
	}
	p.lastRefresh = time.Now()
	if err := p.Load(ctx); err != nil {
		logErr("Failed to reload the Google Drive pool:", err)
	}
	return true
}
