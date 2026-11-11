package drive

import (
	"context"
	"log"
	"sync"
	"time"

	gdrive "google.golang.org/api/drive/v3"
)

// CheckAccountQuota mirrors server.js checkAccountQuota() (line 606-636):
// effective limit = min(real quota, ACCOUNT_STORAGE_CAP_BYTES).
func (p *Pool) CheckAccountQuota(ctx context.Context, email string, svc *gdrive.Service) AccountQuota {
	about, err := svc.About.Get().Fields("storageQuota").Context(ctx).Do()
	if err != nil {
		p.HandleAuthError(email, err)
		log.Printf("Gagal mengecek kuota untuk %s: %v", email, err)
		return AccountQuota{Email: email, Limit: 0, Usage: 0, Free: -1}
	}
	q := about.StorageQuota
	var limit, usage int64
	if q != nil {
		limit = q.Limit
		usage = q.Usage
	}
	if limit == 0 {
		limit = 10 * 1024 * 1024 * 1024 * 1024 // "10 TB" estimate like server.js
	}
	cap := p.cfg.AccountStorageCapBytes()
	effective := limit
	if cap > 0 && cap < limit {
		effective = cap
	}
	free := effective - usage
	if free < 0 {
		free = 0
	}
	return AccountQuota{
		Email:       email,
		Limit:       effective,
		Usage:       usage,
		Free:        free,
		ActualLimit: limit,
		Cap:         &cap,
	}
}

// quotaFor returns the cached quota when fresh, otherwise refreshes it.
func (p *Pool) quotaFor(ctx context.Context, email string, svc *gdrive.Service) AccountQuota {
	p.quotaMu.Lock()
	hit, ok := p.quota[email]
	p.quotaMu.Unlock()
	if ok && time.Now().Before(hit.expires) {
		return hit.val
	}
	val := p.CheckAccountQuota(ctx, email, svc)
	p.quotaMu.Lock()
	p.quota[email] = quotaEntry{val: val, expires: time.Now().Add(quotaTTL)}
	p.quotaMu.Unlock()
	return val
}

// StorageStatus lists quotas for all pooled accounts in parallel.
// (server.js fires them all via Promise.all; Go caps concurrency.)
func (p *Pool) StorageStatus(ctx context.Context) []AccountQuota {
	emails := p.Emails()
	oauth := p.ObservableRemovable()
	results := make([]AccountQuota, len(emails))
	var wg sync.WaitGroup
	sem := make(chan struct{}, parallelScanLimit)
	for i, email := range emails {
		wg.Add(1)
		go func(i int, email string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			svc := p.ClientByEmail(email)
			if svc == nil {
				return
			}
			q := p.CheckAccountQuota(ctx, email, svc)
			q.Removable = oauth[email]
			results[i] = q
		}(i, email)
	}
	wg.Wait()
	return results
}

// ObservableRemovable exposes the OAuth account set for handlers.
func (p *Pool) ObservableRemovable() map[string]bool { return p.OAuthEmailSet() }

// BestUploadAccount mirrors getBestUploadAccount() with a 60s quota cache:
// the account with the most effective free bytes wins.
func (p *Pool) BestUploadAccount(ctx context.Context) (string, int64, error) {
	if p.Size() == 0 {
		return "", 0, ErrPoolEmpty
	}
	emails := p.Emails()
	results := make([]AccountQuota, len(emails))
	var wg sync.WaitGroup
	sem := make(chan struct{}, parallelScanLimit)
	for i, email := range emails {
		wg.Add(1)
		go func(i int, email string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			svc := p.ClientByEmail(email)
			if svc == nil {
				return
			}
			results[i] = p.quotaFor(ctx, email, svc)
		}(i, email)
	}
	wg.Wait()

	bestEmail := ""
	var maxFree int64 = -1
	for _, q := range results {
		if q.Email == "" {
			continue
		}
		if q.Free > maxFree {
			maxFree = q.Free
			bestEmail = q.Email
		}
	}
	if bestEmail == "" || maxFree <= 0 {
		return "", 0, ErrStorageFull
	}
	return bestEmail, maxFree, nil
}

// InvalidateQuota drops cached quota entries so the next upload re-probes
// Google (used after a storageQuotaExceeded upload failure).
func (p *Pool) InvalidateQuota(emails ...string) {
	p.quotaMu.Lock()
	defer p.quotaMu.Unlock()
	if len(emails) == 0 {
		p.quota = make(map[string]quotaEntry)
		return
	}
	for _, e := range emails {
		delete(p.quota, e)
	}
}
