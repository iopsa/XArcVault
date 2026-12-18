// Package drive implements the Google Drive account pool of the original Node version:
// initDrivePool (170-234), pool refresh throttle (239-249), getPrimaryClient
// (455-463) plus the quota/lookup helpers, with parallelism + TTL caching
// improvements noted inline.
package drive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xarcvault/internal/app/config"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const (
	// Mirror the original Node version ANCESTRY_TTL_MS etc.
	ancestryTTL      = 10 * time.Minute
	ancestryMaxDepth = 25
	ancestryMaxSize  = 5000
	// Improvements: metadata + quota caches (not in the original Node version).
	metaTTL     = 2 * time.Minute
	metaMaxSize = 10000
	quotaTTL    = 60 * time.Second
	// Mirror the original Node version POOL_REFRESH_COOLDOWN_MS.
	refreshCooldown = time.Minute
	// Improvement: parallel scans are capped at this many accounts at once.
	parallelScanLimit = 8
)

// Sentinel errors mirroring the thrown error messages in the original Node version.
var (
	ErrNoAccounts  = fmt.Errorf("No Google Drive account is connected. Connect one in the admin panel.")
	ErrPoolEmpty   = fmt.Errorf("The storage pool is empty. Connect a Google Drive account first.")
	ErrStorageFull = fmt.Errorf("All storage is full or unreachable.")
	// ErrPoolLoadDegraded: Load installed a snapshot but some
	// accounts/files were skipped (undecryptable record, broken
	// service-account file, reseal failure). The snapshot is
	// live; reloadDirty stays set so a later save retries.
	// Callers whose own mutation is already pooled (connect,
	// delete) treat it as success-with-warning, not failure.
	ErrPoolLoadDegraded = errors.New("pool load degraded")
)

// TokenRecord is one OAuth2 account entry of oauth_tokens.json.
// Unknown fields are preserved verbatim through read-modify-write
// cycles (Extra), so a newer store format never loses data when this
// build rewrites the file.
type TokenRecord struct {
	Token        string                     `json:"token"`
	RefreshToken string                     `json:"refresh_token"`
	TokenURI     string                     `json:"token_uri"`
	ClientID     string                     `json:"client_id"`
	ClientSecret string                     `json:"client_secret"`
	Scopes       []string                   `json:"scopes"`
	Extra        map[string]json.RawMessage `json:"-"`
}

var tokenRecordKnownFields = map[string]bool{
	"token": true, "refresh_token": true, "token_uri": true,
	"client_id": true, "client_secret": true, "scopes": true,
}

func (r *TokenRecord) UnmarshalJSON(data []byte) error {
	// Reject duplicate keys and case-variant spellings of known
	// fields (Refresh_Token, Client_Secret, ...): encoding/json
	// matches struct fields case-insensitively and keeps only the
	// last duplicate, while the variant spelling itself landed in
	// Extra and was preserved verbatim through every rewrite — a
	// plaintext secret under Refresh_Token therefore survived
	// sealing, rewrites and re-export indefinitely. Failing loud
	// here makes every reader/writer of the store refuse the
	// record instead of persisting the shadow. Genuinely unknown
	// keys still ride through Extra.
	if err := checkTokenRecordKeys(data); err != nil {
		return err
	}
	type alias TokenRecord
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	*r = TokenRecord(a)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for key, raw := range fields {
		if !tokenRecordKnownFields[key] {
			if r.Extra == nil {
				r.Extra = map[string]json.RawMessage{}
			}
			r.Extra[key] = raw
		}
	}
	return nil
}

// checkTokenRecordKeys streams one token record object and refuses
// duplicate keys and non-exact fold-variants of known fields.
func checkTokenRecordKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	first, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := first.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("token record is not an object")
	}
	seen := map[string]bool{}
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyToken.(string)
		if !ok {
			return fmt.Errorf("token record key is not a string")
		}
		if seen[key] {
			return fmt.Errorf("token record has a duplicate key %q; remove the duplicate in oauth_tokens.json", key)
		}
		seen[key] = true
		if !tokenRecordKnownFields[key] {
			for known := range tokenRecordKnownFields {
				if strings.EqualFold(key, known) {
					return fmt.Errorf("token record key %q is a case-variant of %q; rename it to the exact field name %q in oauth_tokens.json (a variant secret would be preserved in plaintext through rewrites)", key, known, known)
				}
			}
		}
		// Skip the value.
		valueToken, err := dec.Token()
		if err != nil {
			return err
		}
		if delim, ok := valueToken.(json.Delim); ok && (delim == '{' || delim == '[') {
			depth := 1
			for depth > 0 {
				tok, err := dec.Token()
				if err != nil {
					return err
				}
				if d, ok := tok.(json.Delim); ok {
					switch d {
					case '{', '[':
						depth++
					case '}', ']':
						depth--
					}
				}
			}
		}
	}
	return nil
}

func (r TokenRecord) MarshalJSON() ([]byte, error) {
	type alias TokenRecord
	data, err := json.Marshal(alias(r))
	if err != nil || len(r.Extra) == 0 {
		return data, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	for key, raw := range r.Extra {
		if tokenRecordKnownFields[key] {
			continue
		}
		for known := range tokenRecordKnownFields {
			if strings.EqualFold(key, known) {
				// Never write a case-variant shadow back out:
				// it may carry a plaintext secret the sealing
				// path cannot see (see UnmarshalJSON).
				return nil, fmt.Errorf("token record key %q is a case-variant of %q; refusing to persist it", key, known)
			}
		}
		fields[key] = raw
	}
	return json.Marshal(fields)
}

// AccountQuota mirrors the JSON returned by /api/storage/status.
type AccountQuota struct {
	Email       string `json:"email"`
	Limit       int64  `json:"limit"`
	Usage       int64  `json:"usage"`
	Free        int64  `json:"free"`
	ActualLimit int64  `json:"actual_limit"`
	Cap         *int64 `json:"cap"`
	Removable   bool   `json:"removable"`
	// Health is "ok", "reconnect_required" (dead OAuth grant) or "error"
	// (quota probe failed for another reason). HealthMessage explains
	// non-ok states for the panel.
	Health        string `json:"health"`
	HealthMessage string `json:"health_message,omitempty"`
	// Stale marks a row served from a StorageStatus round that a
	// pool change superseded (the re-join budget ran out): the
	// numbers describe the previous account set/grant.
	Stale bool `json:"stale,omitempty"`
}

// Account health states surfaced to the panel.
const (
	HealthOK                = "ok"
	HealthReconnectRequired = "reconnect_required"
	HealthError             = "error"
)

type accountHealth struct {
	status  string
	message string
	// epoch/gen identify the health generation this mark belongs
	// to (see HealthStamp): a mark from before a clear can neither
	// stick nor be whitewash-protected afterwards.
	epoch uint64
	gen   uint64
}

// HealthStamp is the health identity of one pooled client captured
// AT CLIENT ACQUISITION: the account email, the pool-wide health
// epoch (bumped by ClearAllHealth, i.e. backup import) and the
// account's own health generation (bumped by ClearHealth/ClearAll-
// Health). Drive errors are reported against the stamp of the
// client that actually made the call — never against an account
// re-derived at error time (the primary may have changed, the
// account may have been reconnected with a fresh grant, or a backup
// imported, while the call was in flight; marking then would stick
// reconnect_required onto the wrong/fresh grant).
type HealthStamp struct {
	Email string
	epoch uint64
	gen   uint64
}

// oauthTokenHTTPTimeout bounds one token-endpoint request made by a
// pooled token source. The token sources capture a Background-lifetime
// context (a request/timeout context would expire and kill every
// future refresh), so the bound lives on the HTTP client carried in
// that context instead: each refresh gets its own 30s, forever.
const oauthTokenHTTPTimeout = 30 * time.Second

// OAuthHTTPContext returns a Background-lifetime context carrying an
// HTTP client with oauthTokenHTTPTimeout, for oauth2 token sources
// and Google credentials. The context itself never expires; only
// each token request is bounded, so a hung token endpoint cannot pin
// a refresh (and every Drive call waiting on it) indefinitely.
func OAuthHTTPContext() context.Context {
	return WithOAuthHTTPClient(context.Background())
}

// WithOAuthHTTPClient adds the bounded token HTTP client to ctx
// (e.g. the connect callback's exchange context, which also carries
// its own overall deadline).
func WithOAuthHTTPClient(ctx context.Context) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient,
		&http.Client{Timeout: oauthTokenHTTPTimeout})
}

type ancestryEntry struct {
	allowed bool
	expires time.Time
}

type metaEntry struct {
	parents []string
	expires time.Time
}

type quotaEntry struct {
	val     AccountQuota
	expires time.Time
}

// Pool holds all connected Drive clients (service accounts + OAuth2 users).
type Pool struct {
	cfg *config.Config

	mu       sync.RWMutex
	clients  map[string]*gdrive.Service
	emails   []string // insertion order, primary account stays untouched
	oauthSet map[string]bool

	refreshMu sync.Mutex
	// refreshSem serializes ReloadThrottled with a ctx-cancellable
	// wait (refreshMu alone blocked waiters past cancellation).
	refreshSem  chan struct{}
	lastRefresh time.Time
	// lastRefreshFail throttles ReloadThrottled retries after a
	// failed load briefly (seconds), instead of burning the full
	// success cooldown or retrying on every lookup miss.
	lastRefreshFail time.Time
	// reloadDirty is set when a Load fails and cleared by the
	// next successful Load: credential saves consult it so a
	// no-change re-save after a failed rotation reload retries
	// the reload instead of reporting plain success while pooled
	// clients keep the old secret.
	reloadDirty atomic.Bool

	// loadMu serializes Load so two concurrent reloads cannot swap
	// snapshots out of order (an older snapshot landing last).
	loadMu sync.Mutex

	// StorageStatus singleflight: concurrent callers share one probe
	// round instead of stampeding Google per panel poll. statusGen
	// is bumped (and the in-flight call detached) whenever the pool
	// accounts change, so a caller arriving after the change never
	// joins — and a waiter never returns — a round probed against
	// the old account set (see invalidateStorageStatus).
	statusMu   sync.Mutex
	statusCall *storageStatusCall
	statusGen  uint64
	// statusRoundSem bounds concurrently PROBING StorageStatus
	// rounds (detached rounds included): an invalidate storm
	// cannot amplify into unbounded parallel Google probes.
	// Queued rounds that were superseded while waiting skip
	// probing entirely (see StorageStatus).
	statusRoundSem chan struct{}

	// Cache generations: every clear/delete/adjust bumps the matching
	// generation, and a fetch that started before the bump must not store
	// its (now stale) verdict afterwards. This extends the find-cache
	// generation pattern to every pool cache.
	ancestryMu  sync.Mutex
	ancestry    map[string]ancestryEntry
	ancestryGen uint64
	// Per-key fetch sequencing (see cache.go): ancestrySeq[id] is
	// the sequence of the latest-started walk touching id; a walk
	// that started earlier must not overwrite its verdict or reset
	// its TTL. Sequence numbers come from one monotonic counter,
	// so resetting the map (size cap / clear) can only drop stale
	// stores, never resurrect them.
	ancestrySeq        map[string]uint64
	ancestrySeqCounter uint64

	metaMu  sync.Mutex
	meta    map[string]metaEntry
	metaGen uint64
	// Per-key fetch sequencing for the parents cache, same scheme
	// as ancestrySeq.
	metaSeq        map[string]uint64
	metaSeqCounter uint64

	quotaMu  sync.Mutex
	quota    map[string]quotaEntry
	quotaGen uint64
	// quotaInvalidateAt coalesces redundant per-account quota
	// invalidations (concurrent chunked uploads invalidating the
	// same scanned set): email -> last invalidation + probe seq.
	quotaInvalidateAt map[string]quotaInvalidateMark
	reserved          map[string]int64 // bytes promised to in-flight uploads, per account
	// pendingDeductions are completed-upload bytes Google's quota
	// probe may not reflect yet (see quota.go): fresh probes have
	// them subtracted until they expire, so invalidating the quota
	// cache can never re-claim bytes a just-finished upload used.
	pendingDeductions map[string][]pendingQuotaDeduction

	tokenMu sync.Mutex // serializes oauth_tokens.json mutations
	// tokenStoreGen is bumped after every successful token-store
	// write through this pool (MutateTokens, ReplaceTokensRaw,
	// RemoveTokensFile — including refresh-token rotation
	// persistence). Load snapshots it before reading the store and
	// retries if it moved while clients were being built, so a
	// rotation/reconnect landing mid-load can never leave the pool
	// seeded with the stale (possibly invalidated) refresh token.
	tokenStoreGen atomic.Uint64
	// oauthTokenFP is the fingerprint (SHA-256, never the token
	// itself) of the seed credential each pooled OAuth client was
	// built from, keyed by email and guarded by mu. Load compares
	// it against the newly stored token: a changed token is a new
	// grant, so a sticky reconnect_required recorded against the
	// old grant is cleared instead of whitewash-blocking the new
	// one forever. Absent for service-account-only accounts.
	oauthTokenFP map[string]string
	// grantFP is the full grant-identity fingerprint per pooled
	// account (guarded by mu): OAuth seed token + effective
	// client ID/secret pair, or service-account key material.
	// Load bumps the health generation whenever it changes (or
	// the account appears/disappears), so a verdict recorded
	// against the old identity — SA key rotation and client_id
	// fixes included, which the token fingerprint alone missed —
	// can neither stick to nor whitewash-block the new one.
	grantFP map[string]string

	healthMu    sync.Mutex
	health      map[string]accountHealth // last known per-account health
	healthGen   map[string]uint64        // per-account health generation (see HealthStamp)
	healthEpoch uint64                   // pool-wide health epoch, bumped by ClearAllHealth
}

// NewPool creates an empty pool.
func NewPool(cfg *config.Config) *Pool {
	return &Pool{
		cfg:               cfg,
		clients:           map[string]*gdrive.Service{},
		oauthSet:          map[string]bool{},
		oauthTokenFP:      map[string]string{},
		grantFP:           map[string]string{},
		statusRoundSem:    make(chan struct{}, maxStorageStatusRounds),
		ancestry:          map[string]ancestryEntry{},
		ancestrySeq:       map[string]uint64{},
		meta:              map[string]metaEntry{},
		metaSeq:           map[string]uint64{},
		quota:             map[string]quotaEntry{},
		quotaInvalidateAt: map[string]quotaInvalidateMark{},
		refreshSem:        make(chan struct{}, 1),
		reserved:          map[string]int64{},
		pendingDeductions: map[string][]pendingQuotaDeduction{},
		health:            map[string]accountHealth{},
		healthGen:         map[string]uint64{},
	}
}

// Load (re)reads credentials/, mirroring initDrivePool(). It swaps the whole
// snapshot atomically so in-flight handlers keep using the previous clients.
//
// The caller's context is deliberately ignored: token sources capture
// the context they are built with and reuse it for every future refresh,
// so building clients on a request context poisons the pool — once that
// request ends, every refresh fails with context.Canceled. Client
// construction runs on a Background-derived timeout context, and token
// sources on plain Background (a timeout context would expire and kill
// refreshes the same way). Loads are serialized with loadMu.
//
// A corrupt or unreadable token store is a loud error and the previous
// snapshot (clients and health) is kept untouched, rather than swapping
// in an empty pool that looks like "no accounts connected".
//
// Token-store changes racing the load (a refresh-token rotation
// persisted by an in-flight client, a reconnect, a delete) are
// detected with tokenStoreGen: the generation is snapshotted before
// the store is read and re-checked under tokenMu at swap time, and
// a moved generation discards the built snapshot and retries from a
// fresh read. Without this, Load could install a client seeded with
// the pre-rotation refresh token Google just invalidated, while the
// stored (valid) token never reached the pool. Each retry is caused
// by a real store write during the (network-free) construction, so
// the loop cannot spin on its own.
// ReloadDirty reports whether the last Load failed (see the
// reloadDirty field): credential handlers use it to retry the
// pool reload on a no-change re-save.
func (p *Pool) ReloadDirty() bool { return p.reloadDirty.Load() }

func (p *Pool) Load(ctx context.Context) error {
	// Bounded lock wait: the detached reload budget (90s) must
	// bound the whole call, including queueing behind a stuck
	// loadMu/tokenMu holder (fsync stall), not just construction.
	if err := lockMutexCtx(ctx, &p.loadMu); err != nil {
		p.reloadDirty.Store(true)
		return err
	}
	// reloadDirty is stored while loadMu is still held: storing it
	// after load() released the lock let a concurrent Load finish
	// and store its own verdict first, so the flag could end up
	// describing whichever goroutine was scheduled last instead of
	// the snapshot actually installed (false-clean defeated the
	// credential re-save retry).
	err := p.loadLocked(ctx)
	p.reloadDirty.Store(err != nil)
	p.loadMu.Unlock()
	return err
}

// lockMutexCtx acquires mu, giving up when ctx ends. A context
// without a deadline takes the plain blocking path (startup), so
// no polling loop runs there; bounded callers poll TryLock —
// sync.Mutex has no context-aware wait, and the poll interval is
// far below any holder's critical section that matters here.
func lockMutexCtx(ctx context.Context, mu *sync.Mutex) error {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		mu.Lock()
		return nil
	}
	for {
		if mu.TryLock() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Millisecond):
		}
	}
}

// loadLocked is Load's body; caller holds loadMu.
func (p *Pool) loadLocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	// Bounded retries with backoff: each retry is caused by a real
	// token-store write during construction, but a pathological
	// write storm must not spin Load (holding loadMu, starving
	// every other reload) forever. On exhaustion the previous
	// snapshot stays installed and the caller sees the error.
	const maxLoadAttempts = 10
	backoff := 10 * time.Millisecond
	// partial collects per-account/file failures of the attempt
	// that swaps: the snapshot still installs (a broken account
	// must not freeze the pool on stale clients), but Load
	// returns ErrPoolLoadDegraded and reloadDirty stays set, so
	// the failure surfaces and a later save retries instead of
	// reporting plain success while an account vanished.
	var partial []string
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		partial = nil
		storeGen := p.tokenStoreGen.Load()
		tokens, undecryptable, err := p.readTokensWithSkipped()
		if err != nil {
			return err
		}
		if undecryptable > 0 {
			partial = append(partial, fmt.Sprintf("%d undecryptable token record(s) skipped", undecryptable))
		}
		if loadAfterTokensReadHook != nil {
			loadAfterTokensReadHook()
		}

		constructCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)

		dir := p.cfg.CredentialsDir()
		clients := map[string]*gdrive.Service{}
		var emails []string
		oauthSet := map[string]bool{}
		tokenFP := map[string]string{}
		grantFP := map[string]string{}

		if entries, err := os.ReadDir(dir); err == nil {
			// Deterministic scan order (ReadDir already sorts;
			// sort explicitly so duplicate resolution below —
			// first file wins — never depends on that).
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			// First file wins for a duplicated service-account
			// email: silently letting the last file overwrite
			// the client made the pooled credential depend on
			// scan order with no trace of the shadowed file.
			saSource := map[string]string{}
			for _, entry := range entries {
				name := entry.Name()
				if entry.IsDir() || !IsServiceAccountCandidateFilename(name) {
					continue
				}
				svc, email, saFP, saFailed := p.loadServiceAccountEx(constructCtx, filepath.Join(dir, name))
				if saFailed {
					partial = append(partial, "service account file "+safeKeyForLog(name)+" failed to load")
				}
				if svc != nil {
					email = NormalizeAccountEmail(email)
					if kept, dup := saSource[email]; dup {
						log.Printf("Duplicate service account %s: keeping %s, ignoring %s (delete or rename one of the files to silence this)", email, safeKeyForLog(kept), safeKeyForLog(name))
						continue
					}
					saSource[email] = name
					if _, dup := clients[email]; !dup {
						emails = append(emails, email)
					}
					clients[email] = svc
					grantFP[email] = saFP
				}
			}
		} else if !os.IsNotExist(err) {
			// Unreadable credentials dir: abort without swapping.
			// Installing the snapshot built here would silently
			// drop every service account; the previous pool and
			// the dirty flag are the honest state.
			cancel()
			return fmt.Errorf("reading credentials directory: %w", err)
		}

		// Token keys are normalized (trimmed + lowercased, like
		// service-account emails above and primary_download_account):
		// a legacy/hand-edited store can hold the same account under
		// case/whitespace variants, and pooling them as distinct
		// accounts would split health, quota and primary selection
		// across spellings the panel can never address. Variants are
		// deduped deterministically (see normalizedTokenAccounts);
		// the first candidate that builds a client wins. A key that
		// does not normalize to a valid account email is skipped
		// loudly there (mirroring the service-account skip above):
		// pooling it would show a live account the panel can never
		// delete and backup export refuses, so it never reaches
		// clients/emails/oauthSet — primary selection, quota and
		// health therefore never see it. Its record stays on disk.
		// Unusable-key records are preserved on disk and logged
		// loudly by normalizedTokenAccounts; they are not a
		// degraded load (no pooled account was lost, and the
		// dirty flag would never clear until hand-edited).
		for _, acct := range normalizedTokenAccounts(tokens) {
			built := false
			for _, rec := range acct.records {
				svc := p.loadOAuthClient(constructCtx, acct.email, rec)
				if svc == nil {
					continue
				}
				if _, dup := clients[acct.email]; !dup {
					emails = append(emails, acct.email)
				}
				clients[acct.email] = svc
				oauthSet[acct.email] = true
				tokenFP[acct.email] = oauthTokenFingerprint(rec)
				grantFP[acct.email] = p.oauthGrantFingerprint(rec)
				built = true
				break
			}
			if !built {
				partial = append(partial, "OAuth account "+acct.email+" failed to build a client")
			}
		}
		cancel()

		// Swap only if the token store did not change while the
		// snapshot was built. The generation check and the swap
		// run under tokenMu (lock order tokenMu -> mu ->
		// healthMu; no path takes tokenMu while holding mu), so a
		// rotation/reconnect either lands before the check (this
		// attempt is discarded and retried from a fresh read) or
		// after the swap (it belongs to the next load, exactly
		// like a rotation by a client handed out before it).
		// Caller gone (request disconnected) while building: do
		// not swap a snapshot nobody asked for anymore; the
		// previous pool stays and reloadDirty makes the next
		// credential save retry.
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := lockMutexCtx(ctx, &p.tokenMu); err != nil {
			return err
		}
		if p.tokenStoreGen.Load() != storeGen {
			p.tokenMu.Unlock()
			if attempt >= maxLoadAttempts {
				return fmt.Errorf("pool load: token store kept changing after %d attempts", maxLoadAttempts)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
			if backoff < 200*time.Millisecond {
				backoff *= 2
			}
			continue
		}
		// Swap and health prune in one mu.Lock section (mu -> healthMu):
		// a stamped acquisition either sees the whole old snapshot with
		// its stamps or the whole new one, never a mix.
		p.mu.Lock()
		oldGrantFP := p.grantFP
		oldClients := p.clients
		p.clients = clients
		p.emails = emails
		p.oauthSet = oauthSet
		p.oauthTokenFP = tokenFP
		p.grantFP = grantFP
		// Preserve last known health for accounts that are still pooled (a
		// reload must not whitewash a dead grant back to "ok" until the
		// next quota probe); prune entries for removed accounts. A fresh
		// reconnect clears its own entry via ClearHealth. Exception: an
		// account whose stored seed token CHANGED since the pooled
		// client was built (rotation persisted while the pooled client
		// held the invalidated token, reconnect, OAuth grant replaced
		// by a service account) is a different grant than the one a
		// sticky reconnect_required was recorded against — keeping the
		// mark would whitewash-block every successful probe of the new
		// grant forever, so clear it and bump the health generation
		// (stamps from the old grant can no longer mark either). The
		// next probe re-marks reconnect_required if the new grant is
		// dead too.
		p.healthMu.Lock()
		if p.healthGen == nil {
			p.healthGen = map[string]uint64{}
		}
		for email := range p.health {
			if _, ok := clients[email]; !ok {
				delete(p.health, email)
			}
		}
		// Bump the health generation UNCONDITIONALLY whenever the
		// grant identity changed — token fingerprint changed or
		// appeared/disappeared (OAuth<->service-account transition),
		// or the account left the pool. The previous conditional
		// bump (only when a reconnect_required mark already existed
		// at swap time) let a probe of the OLD grant that failed
		// after the swap stamp its mark onto the NEW grant, where
		// the whitewash guard then made it unhealable. A changed
		// grant also clears any sticky reconnect_required mark.
		bumpHealth := map[string]bool{}
		for email, oldFP := range oldGrantFP {
			if grantFP[email] != oldFP {
				bumpHealth[email] = true
			}
		}
		for email := range grantFP {
			if _, ok := oldGrantFP[email]; !ok {
				bumpHealth[email] = true
			}
		}
		// Appearing accounts (SA-only included — they have no
		// token fingerprint) and disappearing ones bump too: a
		// stamp captured before the account (re)appeared must not
		// mark the fresh grant.
		for email := range clients {
			if _, ok := oldClients[email]; !ok {
				bumpHealth[email] = true
			}
		}
		for email := range oldClients {
			if _, ok := clients[email]; !ok {
				bumpHealth[email] = true
			}
		}
		for email := range bumpHealth {
			p.healthGen[email]++
			if h, ok := p.health[email]; ok && h.status == HealthReconnectRequired {
				delete(p.health, email)
			}
		}
		p.healthMu.Unlock()
		p.mu.Unlock()
		p.tokenMu.Unlock()
		break
	}
	// Account set changed (connect/reconnect/remove): cached quotas,
	// ancestry verdicts and lookups may reference dead or removed clients.
	// ClearCaches also detaches any in-flight StorageStatus round.
	p.ClearCaches()

	// Migrate a legacy plaintext token store in place (no-op once encrypted).
	if err := p.ensureTokensEncrypted(ctx); err != nil {
		logErr("Failed to encrypt OAuth tokens:", err)
		partial = append(partial, "token reseal failed: "+err.Error())
	}
	if len(partial) > 0 {
		return fmt.Errorf("%w: %s", ErrPoolLoadDegraded, strings.Join(partial, "; "))
	}
	return nil
}

// loadAfterTokensReadHook, when set, runs inside Load right after
// the token store is read (before clients are built). Test seam for
// the store-changes-during-load interleaving; nil in production.
var loadAfterTokensReadHook func()

// oauthTokenFingerprint hashes the seed credential a pooled OAuth
// client is built from (refresh token, or the bare access token of
// a degenerate record), for the changed-grant health heal in Load.
// The fingerprint, never the token, is what the pool retains.
func oauthTokenFingerprint(rec TokenRecord) string {
	seed := rec.RefreshToken
	if seed == "" {
		seed = rec.Token
	}
	if seed == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

// tokenAccountCandidates is one normalized OAuth account and its
// stored records in deterministic preference order.
type tokenAccountCandidates struct {
	email   string
	records []TokenRecord
}

// normalizedTokenAccounts groups token-store records by normalized
// key (trimmed + lowercased), dropping keys that normalize to
// empty and skipping — loudly, with the fix — keys whose
// normalized form is not a valid account email
// (ValidAccountEmail, the DeleteAccount/backup validity): such a
// record is preserved on disk (normalizeTokenStore) but never
// pooled. Accounts come back sorted by normalized email. Within a
// group, records are ordered deterministically regardless of map
// iteration: the exact canonical key first, then keys differing
// only in surrounding whitespace, then only in case, then any
// other variant — lexicographic by raw key within each tier. The
// canonical spelling is what the connect callback writes, so it
// is the freshest grant when variants disagree.
func normalizedTokenAccounts(tokens map[string]TokenRecord) []tokenAccountCandidates {
	out, _ := normalizedTokenAccountsEx(tokens)
	return out
}

// normalizedTokenAccountsEx also reports how many records were
// skipped for an unusable key, for Load's degraded surfacing.
func normalizedTokenAccountsEx(tokens map[string]TokenRecord) ([]tokenAccountCandidates, int) {
	type variant struct {
		raw string
		rec TokenRecord
	}
	groups := map[string][]variant{}
	var skipped []string
	for raw, rec := range tokens {
		email := NormalizeAccountEmail(raw)
		if email == "" {
			continue
		}
		if !ValidAccountEmail(email) {
			skipped = append(skipped, raw)
			continue
		}
		groups[email] = append(groups[email], variant{raw, rec})
	}
	sort.Strings(skipped)
	for _, raw := range skipped {
		log.Printf("Skipping OAuth account with unusable token-store key %s: it is not a valid email address, so the panel cannot show or remove it; fix the key in oauth_tokens.json to the account's email (or delete that record) and restart — the record is preserved on disk until then, and backup export will refuse it", safeKeyForLog(raw))
	}
	emails := make([]string, 0, len(groups))
	for email := range groups {
		emails = append(emails, email)
	}
	sort.Strings(emails)
	out := make([]tokenAccountCandidates, 0, len(emails))
	for _, email := range emails {
		variants := groups[email]
		sort.Slice(variants, func(i, j int) bool {
			ti, tj := tokenKeyTier(email, variants[i].raw), tokenKeyTier(email, variants[j].raw)
			if ti != tj {
				return ti < tj
			}
			return variants[i].raw < variants[j].raw
		})
		acct := tokenAccountCandidates{email: email}
		for _, v := range variants {
			acct.records = append(acct.records, v.rec)
		}
		out = append(out, acct)
	}
	return out, len(skipped)
}

// loadServiceAccount loads one service account JSON; nil on skip/failure.
// The candidate is read through ReadServiceAccountCandidate: a FIFO,
// device or huge .json planted in credentials/ is logged and skipped
// instead of blocking pool load forever or exhausting memory.
func (p *Pool) loadServiceAccount(ctx context.Context, path string) (*gdrive.Service, string, string) {
	svc, email, fp, _ := p.loadServiceAccountEx(ctx, path)
	return svc, email, fp
}

// loadServiceAccountEx additionally reports failed=true for a real
// failure (unreadable/corrupt/unusable credential) as opposed to
// an intentional skip (non-service-account JSON, template file),
// so Load can surface a degraded pool without crying wolf over
// the template files operators keep in credentials/.
func (p *Pool) loadServiceAccountEx(ctx context.Context, path string) (*gdrive.Service, string, string, bool) {
	data, err := ReadServiceAccountCandidate(path)
	if err != nil {
		log.Printf("Failed to load the service account from %s: %v", safeKeyForLog(filepath.Base(path)), err)
		return nil, "", "", true
	}
	var creds struct {
		Type         string `json:"type"`
		PrivateKey   string `json:"private_key"`
		PrivateKeyID string `json:"private_key_id"`
		ClientEmail  string `json:"client_email"`
	}
	if err := json.Unmarshal(data, &creds); err != nil {
		log.Printf("Failed to load the service account from %s: %v", safeKeyForLog(filepath.Base(path)), err)
		return nil, "", "", true
	}
	if creds.Type != "service_account" {
		return nil, "", "", false
	}
	if creds.PrivateKey == "" || strings.Contains(creds.PrivateKey, "YOUR_PRIVATE_KEY") {
		log.Printf("Skipping template/empty service account: %s", safeKeyForLog(creds.ClientEmail))
		return nil, "", "", false
	}
	// A hand-edited client_email with padding/U+FEFF or uppercase
	// letters must not reach Google verbatim as the JWT issuer
	// while the panel shows the normalized address (a
	// clean-looking account that can never authenticate). The
	// in-memory credential JSON is canonicalized — the file on
	// disk is left alone, and backup export refuses it until it
	// is fixed (validateServiceAccounts) — and an address that
	// does not normalize to a usable email is skipped loudly
	// instead of pooled under a dead spelling. Google-issued
	// files are already canonical and pass through byte-identical.
	canonData, email, ok := canonicalServiceAccountJSON(data, creds.ClientEmail)
	if !ok {
		log.Printf("Skipping service account in %s: client_email %s is not a usable email address", safeKeyForLog(filepath.Base(path)), safeKeyForLog(creds.ClientEmail))
		return nil, "", "", true
	}
	if email != creds.ClientEmail {
		log.Printf("Service account in %s has a non-canonical client_email; using %s (fix the file to silence this and to allow backup export)", safeKeyForLog(filepath.Base(path)), email)
		data = canonData
	}
	// Background-lifetime, not the construction ctx: the
	// credential's token source captures it for every future
	// refresh. The HTTP client inside bounds each token request.
	googleCreds, err := google.CredentialsFromJSON(OAuthHTTPContext(), data, gdrive.DriveScope)
	if err != nil {
		log.Printf("Failed to build an auth client from the service account: %v", err)
		return nil, "", "", true
	}
	svc, err := gdrive.NewService(ctx, option.WithTokenSource(googleCreds.TokenSource))
	if err != nil {
		log.Printf("Failed to build an auth client from the service account: %v", err)
		return nil, "", "", true
	}
	log.Printf("Loaded service account: %s", email)
	// Grant identity: key material hash (never the key itself),
	// so rotating the SA key file for the same email is a new
	// grant for health purposes.
	sum := sha256.Sum256([]byte("sa\x00" + email + "\x00" + creds.PrivateKeyID + "\x00" + creds.PrivateKey))
	return svc, email, hex.EncodeToString(sum[:]), false
}

// canonicalServiceAccountJSON returns the credential JSON with
// client_email in canonical form (trimmed of whitespace/U+FEFF,
// lowercased — NormalizeAccountEmail) plus that address. Only
// the client_email entry is rewritten; every other field rides
// through as its raw JSON. ok is false when the address does
// not normalize to a usable email (ValidAccountEmail — the same
// validity token-store keys, DeleteAccount and backup enforce;
// internal whitespace/U+FEFF cannot be repaired by trimming).
func canonicalServiceAccountJSON(data []byte, rawEmail string) ([]byte, string, bool) {
	email := NormalizeAccountEmail(rawEmail)
	if !ValidAccountEmail(email) {
		return nil, "", false
	}
	if rawEmail == email {
		return data, email, true
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, "", false
	}
	raw, _ := json.Marshal(email)
	fields["client_email"] = raw
	out, err := json.Marshal(fields)
	if err != nil {
		return nil, "", false
	}
	return out, email, true
}

// oauthClientID resolves the client ID a token record refreshes
// with: the record's own, trimmed of whitespace/U+FEFF (a
// hand-edited store must not send a padded ID to Google
// verbatim, and a whitespace-only record value must not block
// the fallback), else the configured one. Backup import
// normalizes the stored record the same way; this is the
// defense for a store edited on disk. client_secret is a
// secret and is never trimmed.
func (p *Pool) oauthClientID(rec TokenRecord) string {
	if id := config.TrimIdentifier(rec.ClientID); id != "" {
		return id
	}
	return config.TrimIdentifier(p.cfg.ClientID())
}

// oauthClientSecret resolves the client secret a token record
// refreshes with. When the record's client ID is the configured
// one (or absent, so oauthClientID falls back to it), the
// CONFIGURED secret wins over the copy stored in the record:
// rotating the secret in Settings must reach existing accounts,
// whose records still carry the old secret from connect time —
// preferring the record copy meant rotation only ever applied to
// newly connected accounts and every existing grant kept failing
// with the revoked secret. A record under a different client ID
// keeps its own secret (the configured one belongs to another
// client and cannot pair with it); an empty record secret falls
// back to the configured one, as before. Secrets are never
// trimmed.
func (p *Pool) oauthClientSecret(rec TokenRecord) string {
	configSecret := p.cfg.ClientSecret()
	recID := config.TrimIdentifier(rec.ClientID)
	if configSecret != "" && p.oauthClientID(rec) == config.TrimIdentifier(p.cfg.ClientID()) {
		return configSecret
	}
	if recID == "" && rec.ClientSecret != "" && configSecret == "" {
		// The record carries a secret but no client ID: pairing
		// that (old) secret with the configured (new) client ID
		// fabricates a credential pair Google never issued, and
		// the refresh fails opaquely. Return no secret so the
		// failure is attributable and the account is reported
		// reconnect-required instead.
		return ""
	}
	if rec.ClientSecret != "" {
		return rec.ClientSecret
	}
	return configSecret
}

// oauthGrantFingerprint hashes the full OAuth grant identity a
// pooled client refreshes with: seed token plus the EFFECTIVE
// client ID/secret pair. A client_id fix or secret rotation with
// the same refresh token is a different identity for health
// purposes (a sticky mark from the wrong-client period must not
// survive it). Only the hash is retained.
func (p *Pool) oauthGrantFingerprint(rec TokenRecord) string {
	sum := sha256.Sum256([]byte("oauth\x00" + oauthTokenFingerprint(rec) + "\x00" +
		p.oauthClientID(rec) + "\x00" + p.oauthClientSecret(rec)))
	return hex.EncodeToString(sum[:])
}

// ReconnectRequiredAccounts lists stored OAuth accounts whose
// record still carries a DIFFERENT client ID than the configured
// one (or a secret with no client ID at all, whose pairing is
// unknown): rotating the configured client does not reach them —
// their refresh tokens are bound to the old client — so the
// credential handlers surface them as reconnect-required instead
// of plain success. Sorted, deduplicated, never nil on success.
func (p *Pool) ReconnectRequiredAccounts() ([]string, error) {
	configID := config.TrimIdentifier(p.cfg.ClientID())
	configSecret := p.cfg.ClientSecret()
	p.tokenMu.Lock()
	records, err := p.readTokensLocked()
	p.tokenMu.Unlock()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := []string{}
	for raw, rec := range records {
		email := NormalizeAccountEmail(raw)
		if !ValidAccountEmail(email) || seen[email] {
			continue
		}
		recID := config.TrimIdentifier(rec.ClientID)
		// Different stored client ID: the grant is bound to the
		// old client. No stored ID but a stored secret that is
		// not the configured one: the pairing is unknown and
		// oauthClientSecret refuses to fabricate one.
		mismatch := (recID != "" && recID != configID) ||
			(recID == "" && rec.ClientSecret != "" && rec.ClientSecret != configSecret)
		if mismatch {
			seen[email] = true
			out = append(out, email)
		}
	}
	sort.Strings(out)
	return out, nil
}

// loadOAuthClient builds an auto-refreshing OAuth2 Drive client (parity with
// oauth2Client.setCredentials({refresh_token, access_token})).
func (p *Pool) loadOAuthClient(ctx context.Context, email string, rec TokenRecord) *gdrive.Service {
	clientID := p.oauthClientID(rec)
	clientSecret := p.oauthClientSecret(rec)
	conf := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     google.Endpoint,
	}
	// Seed the source with the refresh token only: a stored access token has
	// no expiry metadata, so oauth2 would treat it as never-expiring and hit
	// Drive with a dead token (Node auto-refreshes on 401; we refresh
	// proactively and then cache until expiry).
	tok := &oauth2.Token{RefreshToken: rec.RefreshToken}
	if rec.RefreshToken == "" && rec.Token != "" {
		// Degenerate store entry: best-effort with the bare access token.
		tok.AccessToken = rec.Token
	}
	// Background-lifetime for the token source (it captures the ctx
	// for future refreshes; the HTTP client inside bounds each
	// refresh request); the wrapper persists rotated refresh tokens
	// so a rotation is never lost when the process restarts.
	source := &persistingTokenSource{
		pool:    p,
		email:   email,
		inner:   conf.TokenSource(OAuthHTTPContext(), tok),
		current: rec.RefreshToken,
	}
	svc, err := gdrive.NewService(ctx, option.WithTokenSource(source))
	if err != nil {
		log.Printf("Failed to load OAuth2 account %s: %v", email, err)
		return nil
	}
	log.Printf("Loaded OAuth2 account: %s", email)
	return svc
}
