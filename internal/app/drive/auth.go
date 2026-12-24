package drive

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"drivestash/internal/app/config"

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
		if containsFoldASCII(rerr.ErrorDescription, "invalid_grant") ||
			containsFoldASCII(rerr.ErrorDescription, "revoked") {
			return true
		}
	}
	var gerr *googleapi.Error
	if errors.As(err, &gerr) && gerr.Code == http.StatusUnauthorized {
		if containsFoldASCII(gerr.Message, "token has been revoked") ||
			containsFoldASCII(gerr.Message, "invalid_grant") {
			return true
		}
	}
	// Case-insensitive substring without lowercasing (and
	// allocating) the whole error string: this runs on every
	// Drive error, most of which are not revocations.
	msg := err.Error()
	return containsFoldASCII(msg, "invalid_grant") ||
		containsFoldASCII(msg, "token has been revoked")
}

// containsFoldASCII reports whether s contains substr
// (already lowercase ASCII) under ASCII case folding,
// without allocating. Non-ASCII bytes compare exactly,
// matching strings.ToLower+Contains for the ASCII needles
// used here.
func containsFoldASCII(s, substr string) bool {
	if len(substr) == 0 {
		return true
	}
	if len(substr) > len(s) {
		return false
	}
	// Fast path: exact (already-lowercase) match, the norm
	// for Google error strings.
	if strings.Contains(s, substr) {
		return true
	}
	for i := 0; i+len(substr) <= len(s); i++ {
		j := 0
		for j < len(substr) {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != substr[j] {
				break
			}
			j++
		}
		if j == len(substr) {
			return true
		}
	}
	return false
}

// CaptureHealthStamp snapshots the current health identity of email.
// Client-acquisition helpers call it when handing out a client;
// callers that claim an account without a client yet (upload target
// selection) call it at claim time and refresh it when the client is
// actually acquired for the Drive leg.
func (p *Pool) CaptureHealthStamp(email string) HealthStamp {
	p.healthMu.RLock()
	defer p.healthMu.RUnlock()
	return p.captureHealthStampLocked(email)
}

// captureHealthStampLocked is CaptureHealthStamp for a caller already
// holding healthMu.
func (p *Pool) captureHealthStampLocked(email string) HealthStamp {
	return HealthStamp{Email: email, epoch: p.healthEpoch, gen: p.healthGen[email], captured: true}
}

// stampCurrentLocked reports whether stamp still identifies
// the account's current grant generation. Caller holds healthMu.
func (p *Pool) stampCurrentLocked(stamp HealthStamp) bool {
	return stamp.Email == "" ||
		(stamp.epoch == p.healthEpoch && stamp.gen == p.healthGen[stamp.Email])
}

// stampCurrent reports whether stamp still identifies the
// account's current grant generation (returned-verdict
// validation: a verdict computed under a since-replaced grant
// must not be served as current).
func (p *Pool) stampCurrent(stamp HealthStamp) bool {
	p.healthMu.RLock()
	defer p.healthMu.RUnlock()
	return p.stampCurrentLocked(stamp)
}

// withCurrentStamp runs fn only if stamp is still current,
// holding healthMu (read lock) across the check and fn: a
// reconnect/import (ClearHealth/ClearAllHealth, Load grant
// change — all bump the generation under the healthMu WRITE
// lock) cannot land between the check and a cache store, so a
// caller holding a pre-swap client that registers its fetch
// AFTER ClearCaches cannot refill the cleared caches with
// old-grant entries. Concurrent stores proceed in parallel
// under the read lock; fn must not take the healthMu write
// lock (markHealthStamp/ClearHealth) or it deadlocks. Lock
// order: healthMu -> cache mutexes (ancestryMu/metaMu/
// nodeMetaMu/quotaMu); no cache path takes healthMu while
// holding those. O(cache) trims run BEFORE withCurrentStamp,
// not inside fn.
func (p *Pool) withCurrentStamp(stamp HealthStamp, fn func()) bool {
	p.healthMu.RLock()
	defer p.healthMu.RUnlock()
	if !p.stampCurrentLocked(stamp) {
		return false
	}
	fn()
	return true
}

// revokedRescanBackoff bounds how often one revoked grant is
// re-handled and rescanned: the first revoked error marks
// reconnect_required, logs and invalidates quota; repeat
// errors for the SAME grant inside the window are no-ops here
// (the sticky mark already says everything), and pool lookups
// skip the account instead of re-probing a dead grant on every
// request (see revokedBackoffActive). After the window the
// next error re-logs/re-invalidates and re-arms, and lookups
// probe again — a grant fixed outside the reconnect flow is
// picked up within one window, never excluded forever. A var
// so tests can shrink it.
var revokedRescanBackoff = time.Minute

// revokedBackoffMark is one account's revoked-handling record:
// the grant identity it applies to and when it expires.
type revokedBackoffMark struct {
	epoch uint64
	gen   uint64
	until time.Time
}

// revokedBackoffActive reports whether stamp's grant is inside
// its revoked rescan backoff: health is reconnect_required for
// exactly this grant generation and the last HandleAuthError
// handling is still fresh. Pool scans skip such accounts (the
// miss is then not definitive, like an excluded primary).
func (p *Pool) revokedBackoffActive(stamp HealthStamp) bool {
	if stamp.Email == "" {
		return false
	}
	p.healthMu.RLock()
	defer p.healthMu.RUnlock()
	mark, ok := p.revokedBackoff[stamp.Email]
	if !ok || mark.epoch != stamp.epoch || mark.gen != stamp.gen ||
		!time.Now().Before(mark.until) {
		return false
	}
	h, ok := p.health[stamp.Email]
	return ok && h.epoch == stamp.epoch && h.gen == stamp.gen &&
		h.status == HealthReconnectRequired
}

// HandleAuthError records an account as needing reconnection when err
// shows its OAuth token was revoked. stamp must be the HealthStamp
// captured when the failing client was acquired: if the account was
// reconnected or a backup imported meanwhile, the verdict describes
// a grant that no longer exists and is dropped instead of sticking
// reconnect_required onto the fresh grant. The account stays in the
// pool (and in the panel, with a Reconnect action) instead of
// silently disappearing; quota checks keep failing for it, so uploads
// already skip it. Any other error is ignored so callers can log and
// continue.
//
// Repeat errors for the same grant inside revokedRescanBackoff
// are dropped after the stamp check: health is already sticky
// reconnect_required, so re-logging and re-invalidating quota
// on every request that touches the dead account is pure spam
// (and each invalidation churned the quota generation/backoff
// state). The window expiry re-arms the full handling.
// isAuthFailure reports a definitive authentication/
// authorization failure of the GRANT itself (round 35 H2):
// 401, or a 403 whose reason is authError /
// insufficientPermissions (missing scope) / domainPolicy.
// A per-file permission refusal
// (insufficientFilePermissions, plain 403/404) is NOT an
// auth failure: that account simply cannot see that file,
// which asymmetric-sharing logic elsewhere treats as
// "cannot see", never as a dead grant.
func isAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	if isTokenRevoked(err) {
		return true
	}
	var gerr *googleapi.Error
	if !errors.As(err, &gerr) {
		return false
	}
	if gerr.Code == http.StatusUnauthorized {
		return true
	}
	if gerr.Code == http.StatusForbidden {
		for _, e := range gerr.Errors {
			switch e.Reason {
			case "authError", "insufficientPermissions", "domainPolicy":
				return true
			}
		}
	}
	return false
}

// IsAuthFailure is isAuthFailure for handlers deciding
// whether a Drive error is a dead-grant verdict (fail
// closed + health mark) or a per-file cannot-see answer.
func IsAuthFailure(err error) bool { return isAuthFailure(err) }

// isQuotaLimitFailure reports a 403 where Google refused
// for quota/rate reasons rather than per-file visibility
// (round 36 H3): the account may still see (and own)
// exactly the hidden children visibility checks look for,
// so callers must fail closed, never treat it as
// cannot-see, and not retry it blindly.
// IsQuotaLimitFailure is isQuotaLimitFailure for handlers
// (definitive-failure classification in delete checks).
func IsQuotaLimitFailure(err error) bool { return isQuotaLimitFailure(err) }

func isQuotaLimitFailure(err error) bool {
	var gerr *googleapi.Error
	if !errors.As(err, &gerr) || gerr.Code != http.StatusForbidden {
		return false
	}
	for _, e := range gerr.Errors {
		switch e.Reason {
		case "quotaExceeded", "dailyLimitExceeded",
			"storageQuotaExceeded", "sharingRateLimitExceeded":
			return true
		}
	}
	return false
}

// HandleQuotaLimitError marks the account health error
// and drops its cached quota row when err is a quota /
// daily-limit 403 (round 36 H3), stamp-guarded like
// HandleAuthError so a reconnected grant is not marked
// for its predecessor's failure. The mark is not sticky:
// the next successful quota probe (forced by the
// invalidation) clears it. Any other error is ignored.
func (p *Pool) HandleQuotaLimitError(stamp HealthStamp, err error) {
	if stamp.Email == "" || !isQuotaLimitFailure(err) {
		return
	}
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	if !p.stampCurrentLocked(stamp) {
		return
	}
	p.markHealthStampLocked(stamp, HealthError,
		"Google refused this account for quota or daily-limit reasons. It will be rechecked automatically.")
	p.invalidateQuota(false, stamp.Email)
}

func (p *Pool) HandleAuthError(stamp HealthStamp, err error) {
	if stamp.Email == "" || err == nil {
		return
	}
	if !isTokenRevoked(err) {
		// Round 35 H2: a definitive 401 / auth-403 that is
		// not a proven revocation still marks the account
		// health error (stamp-guarded, sticky
		// reconnect_required preserved by
		// markHealthStampLocked) and drops its cached
		// quota row, instead of being silently ignored
		// while callers treated the account as merely
		// unable to see a file. Per-file permission
		// refusals (insufficientFilePermissions, plain
		// 403/404) do not mark: the grant is fine.
		if isAuthFailure(err) {
			p.healthMu.Lock()
			if p.stampCurrentLocked(stamp) {
				p.markHealthStampLocked(stamp, HealthError,
					"Google rejected this account's authorization. Reconnect this account if it persists.")
				p.invalidateQuota(false, stamp.Email)
			}
			p.healthMu.Unlock()
		}
		return
	}
	// Check + mark + quota invalidation are ONE healthMu
	// critical section: a stale stamp (account reconnected
	// since the failing call started) must not invalidate the
	// FRESH grant's quota/backoff or cancel its in-flight
	// probe — checking currency and invalidating separately
	// let a reconnect land between them and the stale error
	// still wiped the new grant's cache. Lock order
	// healthMu -> quotaMu -> statusMu (see withCurrentStamp).
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	if !p.stampCurrentLocked(stamp) {
		return
	}
	now := time.Now()
	if mark, ok := p.revokedBackoff[stamp.Email]; ok &&
		mark.epoch == stamp.epoch && mark.gen == stamp.gen &&
		now.Before(mark.until) {
		if h, ok := p.health[stamp.Email]; ok && h.epoch == stamp.epoch &&
			h.gen == stamp.gen && h.status == HealthReconnectRequired {
			return // already handled this window; mark stands
		}
	}
	log.Printf("OAuth token for account %s is invalid/revoked (%s); reconnect required.", logRef(stamp.Email), errStatusForLog(err))
	p.markHealthStampLocked(stamp, HealthReconnectRequired,
		"Google rejected the stored grant (revoked or expired). Reconnect this account.")
	if p.revokedBackoff == nil {
		p.revokedBackoff = map[string]revokedBackoffMark{}
	}
	// Bound growth from removed/renamed accounts; evicting an
	// entry only costs one extra log/invalidate/rescan.
	trimMapSample(p.revokedBackoff, quotaProbeSeqMax)
	p.revokedBackoff[stamp.Email] = revokedBackoffMark{
		epoch: stamp.epoch, gen: stamp.gen, until: now.Add(revokedRescanBackoff),
	}
	// Self-invalidation: does not bump the backoff-clear
	// generation, so the revoked probe that reported this
	// error may still record its probe backoff afterwards.
	p.invalidateQuota(false, stamp.Email)
}

// markHealth records the last known health of one account as of now
// (immediate marks and tests; probes use markHealthStamp with the
// stamp captured when they started).
//
// Whitewash guard: reconnect_required is sticky. A quota probe that was
// already in flight when the grant died (or any later ok/error mark) must
// not overwrite it back to ok/error — only a fresh reconnect
// (ClearHealth) or a new reconnect_required mark changes it. Without
// this, a slow successful probe racing HandleAuthError resurrects a dead
// account in the panel and in upload selection.
func (p *Pool) markHealth(email, status, message string) {
	p.markHealthStamp(p.CaptureHealthStamp(email), status, message)
}

// markHealthStamp is markHealth for a caller that captured the
// health stamp when its probe/client acquisition started: if the
// epoch or the account generation moved (backup import, reconnect),
// the mark is stale and dropped entirely — it must neither re-stick
// a reconnect_required the clear removed nor heal one recorded since.
func (p *Pool) markHealthStamp(stamp HealthStamp, status, message string) {
	if stamp.Email == "" {
		return
	}
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	p.markHealthStampLocked(stamp, status, message)
}

// markHealthStampLocked is markHealthStamp under healthMu
// (write lock).
func (p *Pool) markHealthStampLocked(stamp HealthStamp, status, message string) {
	if p.health == nil {
		p.health = map[string]accountHealth{}
	}
	if p.healthGen == nil {
		p.healthGen = map[string]uint64{}
	}
	if stamp.epoch != p.healthEpoch || stamp.gen != p.healthGen[stamp.Email] {
		return
	}
	if cur, ok := p.health[stamp.Email]; ok && cur.epoch == stamp.epoch && cur.gen == stamp.gen &&
		cur.status == HealthReconnectRequired && status != HealthReconnectRequired {
		return
	}
	p.health[stamp.Email] = accountHealth{status: status, message: message, epoch: stamp.epoch, gen: stamp.gen}
}

// AccountHealth returns the last known health of one account ("ok" when no
// failure has been recorded).
func (p *Pool) AccountHealth(email string) (status, message string) {
	p.healthMu.RLock()
	defer p.healthMu.RUnlock()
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
	email = NormalizeAccountEmail(email)
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		// Every case/whitespace-variant key: deleting only the
		// first (or only case) match would leave the same account
		// pooled under another spelling Load normalizes to email.
		for key := range data {
			if NormalizeAccountEmail(key) == email {
				delete(data, key)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
	defer cancel()
	if err := p.Load(loadCtx); err != nil {
		if errors.Is(err, ErrPoolLoadDegraded) {
			// The removal is pooled; another account/file is
			// degraded. Success-with-warning, not a failed
			// removal the admin would retry pointlessly.
			logErr("Removed account "+logRef(email)+" but the pool reload is degraded:", err)
			return nil
		}
		return err
	}
	return nil
}

// pruneHealthGenLocked bounds healthGen growth from
// accounts that are no longer pooled. Deleting a removed
// account's generation alone is unsafe (a pre-removal stamp
// with generation 0 would match the absent entry if the
// account reappeared), so past account scale the prune is
// paired with an epoch bump invalidating every outstanding
// stamp (fail closed, retry) — ClearAllHealth's trade.
// Caller holds healthMu (write).
//
// The bump must not orphan POOLED accounts' marks: health
// entries and revoked-backoff marks carry the epoch they
// were recorded under, and both the whitewash guard
// (markHealthStampLocked) and revokedBackoffActive match a
// mark against the stamp's epoch. Bumping the epoch without
// re-stamping pooled marks silently disarmed both — a
// sticky reconnect_required could be overwritten by the
// next ok probe and the dead grant rescanned on every
// lookup — even though those accounts never left the pool.
// Re-stamp pooled marks to the new epoch (generation
// untouched, so a mark already stale by generation stays
// stale); non-pooled marks keep the old epoch and stay
// inert, like their pruned generations.
func (p *Pool) pruneHealthGenLocked(pooled func(string) bool) {
	if len(p.healthGen) <= quotaProbeSeqMax {
		return
	}
	p.healthEpoch++
	for email := range p.healthGen {
		if !pooled(email) {
			delete(p.healthGen, email)
		}
	}
	for email, h := range p.health {
		if pooled(email) && h.epoch != p.healthEpoch {
			h.epoch = p.healthEpoch
			p.health[email] = h
		}
	}
	for email, mark := range p.revokedBackoff {
		if pooled(email) && mark.epoch != p.healthEpoch {
			mark.epoch = p.healthEpoch
			p.revokedBackoff[email] = mark
		}
	}
}

// ClearHealth drops the recorded health of one account (fresh reconnect:
// the new grant gets a clean slate instead of the old dead-grant mark)
// and bumps its health generation, invalidating stamps captured
// before the clear.
//
// It takes the pool write lock (mu, then healthMu — the established
// order) even though it only mutates health state: stamped client
// acquisition holds mu.RLock across client selection + stamp capture,
// so the clear can never land between the two and pair a pre-clear
// client with a post-clear stamp (whose errors would then mark the
// fresh grant). Client swaps (Load/SetClient) hold mu.Lock for the
// same reason.
func (p *Pool) ClearHealth(email string) {
	p.mu.Lock()
	p.healthMu.Lock()
	if p.healthGen == nil {
		p.healthGen = map[string]uint64{}
	}
	delete(p.health, email)
	delete(p.revokedBackoff, email)
	p.healthGen[email]++
	if len(p.healthGen) > quotaProbeSeqMax {
		pooled := make(map[string]bool, len(p.emails))
		for _, e := range p.emails {
			pooled[e] = true
		}
		p.pruneHealthGenLocked(func(e string) bool { return pooled[e] })
	}
	// The account's grant just changed (connect/reconnect): a
	// StorageStatus round or cached quota from before the clear
	// describes the old grant and must not be served — and
	// neither may its ancestry/meta/node/find verdicts, which
	// were computed under the old grant's visibility. The
	// clears run while mu+healthMu are still held (round 33
	// low): releasing first left a window where a caller with
	// the NEW stamp was served old-grant cache entries before
	// the invalidation landed, and where new-grant stores
	// landed only to be swept by the clear. Lock order
	// mu -> healthMu -> cache mutexes is the established one
	// (withCurrentStamp holds healthMu across cache stores;
	// no cache path takes healthMu/mu while holding a cache
	// mutex), and clearAccountCaches bounds each cache-lock
	// hold by batching.
	p.clearAccountCaches(email)
	p.InvalidateQuota(email)
	p.invalidateStorageStatus()
	p.healthMu.Unlock()
	p.mu.Unlock()
}

// ClearAllHealth drops every account's recorded health and
// invalidates every outstanding HealthStamp (backup import: the
// restored grants start clean, and probes/clients from before the
// restore cannot mark health afterwards). It bumps the pool-wide
// epoch AND the per-account generation of every pooled account and
// every account with a health/generation entry — an account that
// was pooled but had no health mark yet, or had a mark but was
// since removed, must not keep a live pre-import stamp either. A
// successful probe after the import therefore heals the account
// instead of being blocked by a sticky reconnect_required from the
// old grant.
func (p *Pool) ClearAllHealth() {
	// mu (write) -> healthMu, held across the pooled snapshot and
	// the generation bump: like ClearHealth, this must not interleave
	// with a stamped acquisition's client selection + stamp capture,
	// or a pre-import client could carry a post-import stamp.
	p.mu.Lock()
	pooled := make([]string, len(p.emails))
	copy(pooled, p.emails)
	p.healthMu.Lock()
	if p.healthGen == nil {
		p.healthGen = map[string]uint64{}
	}
	p.healthEpoch++
	for _, email := range pooled {
		p.healthGen[email]++
	}
	for email := range p.health {
		p.healthGen[email]++
	}
	for email := range p.healthGen {
		// Already-bumped keys bump again; harmless. The point is
		// no pre-clear generation survives for any known key.
		p.healthGen[email]++
	}
	// Prune generation entries for accounts no longer pooled:
	// the epoch bump above already invalidates every pre-clear
	// stamp regardless of generation, so tombstones for removed
	// accounts are not needed for safety here (unlike Load,
	// where a pruned-then-reappearing account could re-match an
	// old stamp's generation). Without pruning the map grew by
	// one entry per account ever seen.
	pooledSet := make(map[string]bool, len(pooled))
	for _, email := range pooled {
		pooledSet[email] = true
	}
	for email := range p.healthGen {
		if !pooledSet[email] {
			delete(p.healthGen, email)
		}
	}
	p.health = map[string]accountHealth{}
	p.revokedBackoff = map[string]revokedBackoffMark{}
	// Restored grants: no pre-import cache of any kind
	// (quota, ancestry, meta, node, find, status round) may
	// be served for them. ClearCaches runs under mu+healthMu
	// for the same reason as ClearHealth (round 33 low): no
	// window serving old-grant entries to new-stamp callers.
	p.ClearCaches()
	p.healthMu.Unlock()
	p.mu.Unlock()
}

// persistingTokenSource wraps an oauth2 token source and persists any
// rotated refresh token Google returns, so rotation survives restarts
// instead of the stored (now-invalid) refresh token being reused until
// the grant dies. Persistence failure is logged loudly but does not
// fail the API call that triggered the refresh.
// journalRotationRetryBackoff bounds how often a token source
// retries (and logs) rotation persistence after ANY persist
// failure (journal pending, disk full, permission, corrupt
// store). Without it every Token() call — i.e. every
// Drive call — took the source mutex, attempted persistence and
// logged, serializing the account's traffic behind a known-
// blocked write. A var so tests can shrink it.
var journalRotationRetryBackoff = 30 * time.Second

type persistingTokenSource struct {
	pool  *Pool
	email string
	inner oauth2.TokenSource

	mu      sync.Mutex
	current string // last refresh token known to be persisted
	// nextPersistRetry is the persist-failure backoff deadline:
	// Token() returns the in-memory token immediately until it
	// passes, without attempting persistence or logging.
	nextPersistRetry time.Time
	// persisting/pending (round 33 low): persistence (token-store
	// read-modify-write + fsync under tokenMu) runs OUTSIDE s.mu
	// so concurrent Token() calls for this account are not
	// serialized behind disk IO. One persist is in flight at a
	// time; a newer rotation seen meanwhile is remembered in
	// pending and persisted by the in-flight goroutine's loop
	// (or the next Token() after a failure backoff).
	persisting bool
	pending    string
}

func (s *persistingTokenSource) Token() (*oauth2.Token, error) {
	tok, err := s.inner.Token()
	if err != nil || tok == nil {
		return tok, err
	}
	// Same trimming rule as seeding (seedRefreshToken).
	refresh := config.TrimIdentifier(tok.RefreshToken)
	if refresh == "" {
		return tok, err
	}
	s.mu.Lock()
	if refresh == s.current {
		s.mu.Unlock()
		return tok, nil
	}
	// refresh == s.pending with no persist in flight and the
	// backoff expired is the retry trigger for a rotation whose
	// earlier persist failed: fall through and persist it now
	// instead of treating pending as already handled forever.
	if s.persisting {
		// A persist is already in flight outside the mutex;
		// remember the newest rotation for its loop instead
		// of queueing this Token() behind disk IO.
		s.pending = refresh
		s.mu.Unlock()
		return tok, nil
	}
	if time.Now().Before(s.nextPersistRetry) {
		// Persist-failure backoff: the rotation stays in memory
		// and a Token() after the deadline retries the CAS.
		s.pending = refresh
		s.mu.Unlock()
		return tok, nil
	}
	s.persisting = true
	s.pending = refresh
	s.mu.Unlock()
	// Persist synchronously for THIS caller (rotation durability
	// before the API call proceeds, as before) but without
	// holding s.mu: concurrent Token() calls return immediately
	// and only record their newest rotation in pending.
	s.persistPending()
	return tok, nil
}

// persistPending drains s.pending one CAS at a time until no
// newer rotation is waiting or a persist fails (backoff armed;
// pending keeps the rotation for a later Token() retry). The
// caller must have set persisting=true; this clears it.
func (s *persistingTokenSource) persistPending() {
	for {
		s.mu.Lock()
		refresh := s.pending
		expected := s.current
		if refresh == "" || refresh == expected {
			s.pending = ""
			s.persisting = false
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		applied, merr := s.pool.persistRotatedRefreshToken(s.email, expected, refresh)
		s.mu.Lock()
		if merr != nil {
			// Backoff on EVERY persist error, not just
			// journal-pending: disk-full/permission/
			// corrupt-store failures otherwise retry (and
			// log) on every Token() call. s.current stays
			// at expected and pending keeps the newest
			// rotation, so a later Token() retries the CAS
			// instead of losing it (including after a
			// journal-pending block clears).
			s.nextPersistRetry = time.Now().Add(journalRotationRetryBackoff)
			s.persisting = false
			s.mu.Unlock()
			if !errors.Is(merr, config.ErrJournalPending) {
				logErr("Failed to persist rotated refresh token for "+logRef(s.email)+":", merr)
			}
			// Journal-pending already logged (throttled
			// per account) inside persistRotatedRefreshToken.
			return
		}
		s.nextPersistRetry = time.Time{}
		// Whether applied or superseded by a newer grant,
		// this source's latest known rotation is refresh: a
		// future rotation CASes against it and still cannot
		// overwrite the newer stored grant.
		_ = applied
		s.current = refresh
		if s.pending == refresh {
			s.pending = ""
		}
		s.mu.Unlock()
	}
}

// persistRotatedRefreshToken stores a rotated refresh token only if the
// stored value is still expected (compare-and-swap). If the account was
// reconnected meanwhile, the stored grant is newer than this token
// source's and must not be overwritten by its stale rotation; if the
// account was removed, it is not resurrected. Returns whether the
// rotation was applied.
//
// The CAS is judged on the record Load would pool — the
// deterministic-preference decryptable variant (tokenKeyTier order) —
// not whichever variant map iteration finds first. On a match every
// case/whitespace variant is deleted and the updated record is
// written under the canonical key: updating only the matched
// spelling would leave a stale variant that preference order could
// resurrect over the rotation. On a mismatch nothing is touched
// (MutateTokens still dedupes the variants to the preferred record,
// which is the newer grant).
func (p *Pool) persistRotatedRefreshToken(email, expected, refresh string) (bool, error) {
	if p.cfg.JournalPending() {
		// Do not persist: journal recovery at restart would
		// restore the pre-import (now rotated-away, dead)
		// refresh token over this one either way, and writing
		// now only makes the rollback resurrect a dead grant
		// after a restart the admin was told to perform.
		// Return the error (not false/nil) so the token source
		// does NOT advance its persisted-token marker: the
		// rotated token stays in memory for Drive calls, and
		// the next Token() after the journal clears — restart
		// or any in-process clear — retries the CAS instead of
		// the rotation being silently forgotten.
		// Throttled per account: multiple pooled sources (or a
		// rebuilt client) must not each log on every attempt.
		acct := NormalizeAccountEmail(email)
		p.journalRotationLogMu.Lock()
		if p.journalRotationLogAt == nil {
			p.journalRotationLogAt = map[string]time.Time{}
		}
		trimMapSample(p.journalRotationLogAt, quotaProbeSeqMax)
		last := p.journalRotationLogAt[acct]
		if time.Since(last) >= journalRotationRetryBackoff {
			p.journalRotationLogAt[acct] = time.Now()
			log.Printf("Not persisting rotated refresh token for %s: backup import journal pending recovery; restart the server.", logRef(acct))
		}
		p.journalRotationLogMu.Unlock()
		return false, config.ErrJournalPending
	}
	email = NormalizeAccountEmail(email)
	expected = config.TrimIdentifier(expected)
	refresh = config.TrimIdentifier(refresh)
	applied := false
	err := p.mutateTokensEx(func(data map[string]TokenRecord, undecryptable map[string]bool) error {
		var variants []string
		for key := range data {
			if NormalizeAccountEmail(key) == email {
				variants = append(variants, key)
			}
		}
		if len(variants) == 0 {
			// Account was removed while refreshing; do not resurrect it.
			return nil
		}
		sort.Slice(variants, func(i, j int) bool {
			if ti, tj := tokenKeyTier(email, variants[i]), tokenKeyTier(email, variants[j]); ti != tj {
				return ti < tj
			}
			return variants[i] < variants[j]
		})
		// Preferred decryptable variant, mirroring Load (which
		// skips undecryptable records entirely).
		preferred := ""
		for _, key := range variants {
			if !undecryptable[key] {
				preferred = key
				break
			}
		}
		if preferred == "" {
			// Only undecryptable variants remain; this source's
			// grant is not the stored one. Leave them preserved.
			return nil
		}
		rec := data[preferred]
		// Judged trimmed, like seeding: a hand-padded stored
		// token is the same grant the source was seeded with.
		if stored := seedRefreshToken(rec); stored != expected && stored != refresh {
			// Stored grant changed under us (reconnect):
			// keep the newer one.
			return nil
		}
		for _, key := range variants {
			delete(data, key)
		}
		rec.RefreshToken = refresh
		data[email] = rec
		applied = true
		return nil
	})
	return applied, err
}
