package drive

import (
	"context"
	"log"
	"sync"
	"time"

	gdrive "google.golang.org/api/drive/v3"
)

// CheckAccountQuota implements checkAccountQuota() (line 606-636):
// effective limit = min(real quota, ACCOUNT_STORAGE_CAP_BYTES).
func (p *Pool) CheckAccountQuota(ctx context.Context, email string, svc *gdrive.Service) AccountQuota {
	about, err := svc.About.Get().Fields("storageQuota").Context(ctx).Do()
	if err != nil {
		p.HandleAuthError(email, err)
		log.Printf("Failed to check quota for %s: %v", email, err)
		q := AccountQuota{Email: email, Limit: 0, Usage: 0, Free: -1, Health: HealthError,
			HealthMessage: "Failed to check quota: " + err.Error()}
		if status, message := p.AccountHealth(email); status == HealthReconnectRequired {
			q.Health, q.HealthMessage = status, message
		} else {
			p.markHealth(email, HealthError, q.HealthMessage)
		}
		return q
	}
	p.markHealth(email, HealthOK, "")
	q := about.StorageQuota
	var limit, usage int64
	if q != nil {
		limit = q.Limit
		usage = q.Usage
	}
	if limit == 0 {
		limit = 10 * 1024 * 1024 * 1024 * 1024 // "10 TB" estimate by design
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
		Health:      HealthOK,
	}
}

// quotaErrorTTL caches failed quota probes only briefly: a transient
// error (or a just-reconnected account) must not stay "full/error" for
// the full success TTL and starve uploads.
const quotaErrorTTL = 5 * time.Second

func quotaCacheTTL(q AccountQuota) time.Duration {
	if q.Health != HealthOK || q.Free < 0 {
		return quotaErrorTTL
	}
	return quotaTTL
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
	if p.quota == nil {
		p.quota = map[string]quotaEntry{}
	}
	p.quota[email] = quotaEntry{val: val, expires: time.Now().Add(quotaCacheTTL(val))}
	p.quotaMu.Unlock()
	return val
}

// storageStatusCall is one in-flight StorageStatus probe round shared
// by concurrent callers (singleflight).
type storageStatusCall struct {
	done    chan struct{}
	results []AccountQuota
}

// StorageStatus lists quotas for all pooled accounts in parallel.
// Concurrent callers share a single probe round (the panel polls this
// endpoint; each round is one Google call per account). The probe runs
// on a detached timeout context so one caller disconnecting does not
// poison the shared result for the others.
func (p *Pool) StorageStatus(ctx context.Context) []AccountQuota {
	p.statusMu.Lock()
	if p.statusCall != nil {
		call := p.statusCall
		p.statusMu.Unlock()
		select {
		case <-call.done:
			return call.results
		case <-ctx.Done():
			// Caller went away; the shared round continues for others.
			<-call.done
			return call.results
		}
	}
	call := &storageStatusCall{done: make(chan struct{})}
	p.statusCall = call
	p.statusMu.Unlock()

	probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	call.results = p.storageStatusProbe(probeCtx)
	cancel()

	p.statusMu.Lock()
	p.statusCall = nil
	p.statusMu.Unlock()
	close(call.done)
	return call.results
}

func (p *Pool) storageStatusProbe(ctx context.Context) []AccountQuota {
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
				results[i] = AccountQuota{Email: email, Free: -1, Health: HealthError,
					HealthMessage: "Account client unavailable."}
				return
			}
			q := p.CheckAccountQuota(ctx, email, svc)
			// Feed the upload quota cache so BestUploadAccount does
			// not immediately re-probe what the panel just learned.
			p.quotaMu.Lock()
			if p.quota == nil {
				p.quota = map[string]quotaEntry{}
			}
			p.quota[email] = quotaEntry{val: q, expires: time.Now().Add(quotaCacheTTL(q))}
			p.quotaMu.Unlock()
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

	p.quotaMu.Lock()
	reserved := make(map[string]int64, len(p.reserved))
	for k, v := range p.reserved {
		reserved[k] = v
	}
	p.quotaMu.Unlock()
	bestEmail, maxFree := chooseBestAccount(results, reserved, 0)
	if bestEmail == "" || maxFree <= 0 {
		return "", 0, ErrStorageFull
	}
	return bestEmail, maxFree, nil
}

// chooseBestAccount picks the account with the most free bytes after
// subtracting in-flight upload reservations. need>0 requires that much room.
func chooseBestAccount(results []AccountQuota, reserved map[string]int64, need int64) (string, int64) {
	bestEmail := ""
	var maxFree int64 = -1
	for _, q := range results {
		if q.Email == "" || q.Free < 0 || q.Health == HealthReconnectRequired {
			continue
		}
		free := q.Free - reserved[q.Email]
		if free < need {
			continue
		}
		if free > maxFree {
			maxFree = free
			bestEmail = q.Email
		}
	}
	return bestEmail, maxFree
}

// ReserveUpload promises bytes of an account's free space to one in-flight
// upload, so parallel uploads spread across accounts instead of all piling
// onto the same cached quota and failing late at Google. Always pair with
// ReleaseUpload. Returns false when the account no longer has room.
func (p *Pool) ReserveUpload(email string, bytes int64) bool {
	if bytes <= 0 {
		return true
	}
	p.quotaMu.Lock()
	defer p.quotaMu.Unlock()
	if hit, ok := p.quota[email]; ok && hit.val.Free >= 0 &&
		hit.val.Free-p.reserved[email] < bytes {
		return false
	}
	p.reserved[email] += bytes
	return true
}

// ReleaseUpload returns a reservation made by ReserveUpload.
func (p *Pool) ReleaseUpload(email string, bytes int64) {
	if bytes <= 0 {
		return
	}
	p.quotaMu.Lock()
	defer p.quotaMu.Unlock()
	p.reserved[email] -= bytes
	if p.reserved[email] <= 0 {
		delete(p.reserved, email)
	}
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
