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
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"drivestash/internal/app/config"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const (
	// Mirror the original Node version ANCESTRY_TTL_MS etc.
	ancestryTTL = 10 * time.Minute
	// ancestryNegativeTTL bounds a certain-negative verdict
	// (outside the archive): a file moved INTO the archive
	// outside the panel (no tombstone) must not keep answering
	// "outside" for the full positive TTL. Positive verdicts
	// keep ancestryTTL (they are not short-circuited anyway;
	// the walk re-checks trashed/moved ancestors via nodeMeta).
	ancestryNegativeTTL = 30 * time.Second
	ancestryMaxDepth    = 25
	ancestryMaxSize     = 5000
	// Improvements: metadata + quota caches (not in the original Node version).
	metaTTL     = 2 * time.Minute
	metaMaxSize = 10000
	quotaTTL    = 60 * time.Second
	// Mirror the original Node version POOL_REFRESH_COOLDOWN_MS.
	refreshCooldown = time.Minute
	// Improvement: parallel scans are capped at this many accounts at once.
	parallelScanLimit = 8
)

// maxCredentialsFiles caps how many service-account candidate
// files one Load parses/builds: a credentials dir stuffed with
// thousands of .json files (planted or accidental) must not turn
// every reload into unbounded file reads and client builds.
// Candidates past the cap (sorted order, deterministic) are
// skipped as degraded so the operator sees it. A var so tests
// can shrink it.
var maxCredentialsFiles = 512

// maxOAuthAccounts caps how many OAuth accounts one Load pools,
// mirroring maxCredentialsFiles for service accounts: a token
// store stuffed with thousands of records (planted, corrupted
// import, runaway connect loop) must not turn every reload into
// unbounded client builds or every pool scan into thousands of
// probes. Accounts past the cap (sorted-email order,
// deterministic) are skipped as degraded so the operator sees
// it; their records stay on disk untouched. A var so tests can
// shrink it.
var maxOAuthAccounts = 512

// maxCredentialsScanEntries bounds how many directory entries
// one Load scans looking for service-account candidates: the
// credentials dir is operator-controlled, but a stuffed dir
// (tens of thousands of stray files) must not turn every reload
// into an unbounded ReadDir allocation/sort. A var so tests can
// shrink it.
var maxCredentialsScanEntries = 65536

// scanCredentialsDir streams the credentials directory in
// batches and returns the sorted service-account candidate
// filenames, keeping only the smallest maxCredentialsFiles+1
// (enough for Load to parse the cap and report the overflow):
// memory stays bounded however many files the directory holds.
// A COMPLETE scan's kept set is the same sorted prefix an
// unbounded ReadDir+sort would have produced. truncated
// reports that the scan stopped early (entry-scan cap, or a
// mid-scan ReadDir error): the kept set is then only the
// smallest candidates among the entries actually scanned —
// unseen entries might sort earlier — and Load must surface
// the snapshot as degraded, never clean. A mid-scan error is
// returned WITH the partial names and truncated=true so Load
// can install a degraded snapshot; an open error returns no
// names and truncated=false, and Load aborts on it.
func scanCredentialsDir(dir string) (names []string, truncated bool, err error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	return scanCredentialsEntries(func() ([]credDirEntry, error) {
		entries, rerr := f.ReadDir(256)
		out := make([]credDirEntry, len(entries))
		for i, entry := range entries {
			out[i] = credDirEntry{name: entry.Name(), isDir: entry.IsDir()}
		}
		return out, rerr
	})
}

// credDirEntry is one directory entry for scanCredentialsEntries
// (a seam so tests can inject a mid-scan ReadDir error).
type credDirEntry struct {
	name  string
	isDir bool
}

// scanCredentialsEntries is scanCredentialsDir's loop over a
// batch source. Entries returned alongside an error are still
// processed; a non-EOF error then ends the scan as truncated
// with the error preserved (it used to be swallowed, so a
// mid-scan failure installed a clean snapshot silently missing
// every service account past the failure point).
func scanCredentialsEntries(next func() ([]credDirEntry, error)) (names []string, truncated bool, err error) {
	keep := maxCredentialsFiles + 1
	scanned := 0
	for {
		entries, rerr := next()
		for _, entry := range entries {
			scanned++
			if scanned > maxCredentialsScanEntries {
				truncated = true
				break
			}
			if entry.isDir || !IsServiceAccountCandidateFilename(entry.name) {
				continue
			}
			names = append(names, entry.name)
			if len(names) > 2*keep {
				sort.Strings(names)
				names = names[:keep]
			}
		}
		if truncated {
			break
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				sort.Strings(names)
				if len(names) > keep {
					names = names[:keep]
				}
				return names, true, rerr
			}
			break
		}
		if len(entries) == 0 {
			break // defensive: a batch source must not spin
		}
	}
	sort.Strings(names)
	if len(names) > keep {
		names = names[:keep]
	}
	return names, truncated, nil
}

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
			return fmt.Errorf("token record has a duplicate key %s; remove the duplicate in oauth_tokens.json", safeKeyForLog(key))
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
	// Degraded marks rows served while the installed pool
	// snapshot is degraded (LoadStatus().Degraded: some
	// accounts/files were skipped at load). Not serialized:
	// handlers surface pool degradation via LoadStatus, and the
	// storage-status JSON shape is unchanged.
	Degraded bool `json:"-"`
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
	// captured distinguishes a stamp taken from the pool
	// (epoch/gen may legitimately both be 0 for the first
	// grant) from an email-only placeholder (round 34 low:
	// quota store treated epoch==0&&gen==0 as unstamped, so
	// a first-grant row could be served to a later grant).
	captured bool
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
		&http.Client{Timeout: oauthTokenHTTPTimeout, Transport: driveTransport})
}

// driveTransport is the shared transport for every pooled
// Drive client (round 34 perf): the default transport keeps
// only 2 idle connections per host, so parallel delete /
// enumeration / scan workers (up to 32) constantly re-dialed
// TLS to www.googleapis.com / upload.googleapis.com. 32 idle
// per host matches delete parallelism; sharing one transport
// across accounts pools connections to the same Google hosts
// instead of fragmenting them per client. No client Timeout:
// callers bound each call with contexts (uploads/downloads
// are long streams).
var driveTransport = func() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 32
	tr.MaxIdleConns = 128
	return tr
}()

// NewDriveService builds a Drive client around ts on the
// shared transport. Equivalent to option.WithTokenSource
// (which wraps the default transport) with the idle pool
// widened.
func NewDriveService(ctx context.Context, ts oauth2.TokenSource) (*gdrive.Service, error) {
	client := &http.Client{Transport: &oauth2.Transport{Source: ts, Base: driveTransport}}
	return gdrive.NewService(ctx, option.WithHTTPClient(client))
}

type ancestryEntry struct {
	allowed bool
	// root is the archive root the verdict was computed against:
	// a verdict for a previous root must never be served under a
	// new one, even in the window before ClearCaches lands.
	root    string
	expires time.Time
	// deleteSeq: ancestry delete counter at store time; a
	// later tombstone lazily invalidates on read.
	deleteSeq uint64
	// proof is the set of nodes the verdict depends on (see
	// withinResult.proof): ancestryGet drops the entry when
	// ANY proof node was tombstoned after deleteSeq, not just
	// the file itself — a folder moved into the archive (its
	// delete/move tombstones only the folder) must invalidate
	// a derived negative cached for a file under it instead
	// of answering stale for the whole ancestryTTL.
	proof proofSet
}

// accountNodeKey keys the per-account node caches: parents and
// trashed state are visibility-dependent, so a node fetched via
// one account (which may not see the parent folder) must not
// poison the same node's verdict for another account.
type accountNodeKey struct {
	email string
	id    string
}

type metaEntry struct {
	parents []string
	expires time.Time
	// deleteSeq: meta delete counter at store time; a later
	// tombstone lazily invalidates on read.
	deleteSeq uint64
}

type quotaEntry struct {
	val     AccountQuota
	expires time.Time
	// epoch/gen identify the grant that probed this row;
	// stamped=false for rows seeded without a stamp (tests),
	// which are served to any stamp as before.
	epoch   uint64
	gen     uint64
	stamped bool
	// rowSeq identifies this probed row generation
	// (round 35): assigned on every probe store, preserved
	// by relative adjustments (upload adjust / delete
	// credit). A delete credits only against the row it
	// snapshotted before deleting; a probe stored
	// mid-delete (usage may already reflect part of the
	// delete) has a different rowSeq and must not be
	// credited again.
	rowSeq uint64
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
	// lastDegradedRefresh / degradedStoreGen record the last
	// Load that installed a degraded snapshot (ErrPoolLoadDegraded)
	// and the token-store generation at that point. ReloadThrottled
	// treats that snapshot as installed (success-with-warning) and
	// suppresses repeat degraded loads for refreshCooldown unless
	// the token store changed meanwhile (a mutation is the likely
	// fix); an external service-account fix is picked up after the
	// cooldown, exactly like a successful reload.
	lastDegradedRefresh time.Time
	degradedStoreGen    uint64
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
	// cacheEpoch is bumped at the END of ClearCaches (which Load
	// runs inside the swap lock on a changed snapshot): a cache
	// hit read before the clear but returned after it is detected
	// by the epoch change and re-read instead of serving
	// old-grant state after the swap.
	cacheEpoch atomic.Uint64

	ancestryMu  sync.Mutex
	ancestry    map[accountNodeKey]ancestryEntry
	ancestryGen uint64 // clear generation only (ClearCaches)
	// Per-file delete tombstones (see cache.go): AncestryDelete
	// scopes to the deleted file instead of bumping ancestryGen
	// and killing every in-flight walk pool-wide.
	ancestryDeletes deleteTombstones[string]
	// ancestryCalls is the checkWithin singleflight.
	ancestryCalls map[ancestryCallKey]*ancestryCall
	// Per-key fetch sequencing (see cache.go): ancestrySeq[id] is
	// the sequence of the latest-started walk touching id; a walk
	// that started earlier must not overwrite its verdict or reset
	// its TTL. Sequence numbers come from one monotonic counter,
	// so resetting the map (size cap / clear) can only drop stale
	// stores, never resurrect them.
	ancestrySeq        map[accountNodeKey]uint64
	ancestrySeqCounter uint64

	metaMu  sync.Mutex
	meta    map[accountNodeKey]metaEntry
	metaGen uint64 // clear generation only (ClearCaches)
	// nodeMetaClearGen is the nodeMeta side cache's per-pool
	// clear generation, guarded by nodeMetaMu (cache.go). It
	// lives here instead of a package-global map[*Pool]uint64
	// that grew per Pool ever created and kept discarded
	// pools alive through its pointer keys.
	nodeMetaClearGen uint64
	// Per-file delete tombstones for the parents cache, same
	// scoping as ancestryDeletes.
	metaDeletes deleteTombstones[string]
	// nodeCalls is the cachedNode fetch singleflight (own mutex:
	// registration/completion never nest inside metaMu/nodeMetaMu).
	nodeCallMu sync.Mutex
	nodeCalls  map[nodeCallKey]*nodeCall
	// Per-key fetch sequencing for the parents cache, same scheme
	// as ancestrySeq.
	metaSeq        map[accountNodeKey]uint64
	metaSeqCounter uint64

	quotaMu  sync.Mutex
	quota    map[string]quotaEntry
	quotaGen uint64
	// quotaAcctGen is the per-account quota generation: an
	// invalidation/adjustment for one account must not discard
	// every other account's in-flight probe store (the global
	// quotaGen alone did). quotaGen remains the pool-wide epoch
	// bumped by ClearCaches/InvalidateQuotaAll.
	quotaAcctGen map[string]uint64
	// quotaAcctGenCounter issues quotaAcctGen values from one
	// monotonic counter (guarded by quotaMu): trimming or
	// resetting the map can never make a later bump reissue a
	// value an in-flight probe snapshotted before the trim
	// (ABA resurrection of a stale store).
	quotaAcctGenCounter uint64
	// quotaCalls is the per-account quota-probe singleflight:
	// concurrent quotaFor cache misses for one account share one
	// Google probe instead of stampeding About.Get.
	quotaCalls map[quotaCallKey]*quotaCall
	// quotaProbeSeq is the per-account probe sequence (only the
	// latest-started probe may store), guarded by quotaMu like
	// every other quota map. It used to live in a package-global
	// map under its own mutex, which forced InvalidateQuota to
	// snapshot sequences outside quotaMu and race probe starts
	// against the coalescing decision. Sequence values come from
	// the monotonic counter, so pruning the map can only drop
	// in-flight stores, never resurrect a stale one.
	quotaProbeSeq        map[string]uint64
	quotaProbeSeqCounter uint64
	// quotaRowSeqCounter issues quotaEntry.rowSeq values
	// (guarded by quotaMu, monotonic: never reissued).
	quotaRowSeqCounter uint64
	// quotaInvalidateAt coalesces redundant per-account quota
	// invalidations (concurrent chunked uploads invalidating the
	// same scanned set): email -> last invalidation + probe seq.
	quotaInvalidateAt map[string]quotaInvalidateMark
	// quotaBackoff holds per-account probe backoff rows for
	// deadline/revoked probe failures (see quota.go): served
	// instead of re-probing a blackhole/dead grant every poll.
	quotaBackoff map[string]quotaBackoffEntry
	// quotaBackoffClearGen counts explicit backoff clears per
	// account (InvalidateQuota/adjust, even when the quota
	// generation bump coalesces away): a probe snapshots it at
	// registration and its backoff write is dropped if a clear
	// landed meanwhile, checked atomically under quotaMu —
	// an explicit invalidation racing the write can no longer
	// be undone by it. The revoked grant's self-invalidation
	// (HandleAuthError) deliberately does not bump it.
	quotaBackoffClearGen map[string]uint64
	// quotaBackoffClearGenCounter issues quotaBackoffClearGen
	// values from one monotonic counter (guarded by quotaMu),
	// like quotaAcctGenCounter: trimming or resetting the map
	// can never reissue a value a pre-trim probe snapshotted,
	// which would let its backoff write land after an
	// explicit clear (ABA).
	quotaBackoffClearGenCounter uint64
	reserved                    map[string]int64 // bytes promised to in-flight uploads, per account
	// pendingDeductions are completed-upload bytes Google's quota
	// probe may not reflect yet (see quota.go): fresh probes have
	// them subtracted until they expire, so invalidating the quota
	// cache can never re-claim bytes a just-finished upload used.
	pendingDeductions map[string]pendingDeductionList
	// pendingPruneAt is the last cross-account pending-deduction
	// prune (see adjustQuotaAfterUploadLocked): the full scan is
	// throttled so upload bursts stay amortized O(1) per append.
	pendingPruneAt time.Time

	tokenMu sync.Mutex // serializes oauth_tokens.json mutations
	// journalRotationLogAt throttles the journal-pending rotation
	// log to once per backoff window per account (see auth.go).
	journalRotationLogMu sync.Mutex
	journalRotationLogAt map[string]time.Time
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

	// healthMu guards health/healthGen/healthEpoch. It is an
	// RWMutex: withCurrentStamp holds a READ lock across its
	// check+cache-store (stores for different accounts proceed
	// in parallel), while generation bumps (ClearHealth/
	// ClearAllHealth/Load grant change) and health marks take
	// the write lock, so a bump still cannot land between a
	// stamp check and the store it guards.
	healthMu    sync.RWMutex
	health      map[string]accountHealth // last known per-account health
	healthGen   map[string]uint64        // per-account health generation (see HealthStamp)
	healthEpoch uint64                   // pool-wide health epoch, bumped by ClearAllHealth
	// revokedBackoff records, per account, the grant identity
	// and deadline of the last HandleAuthError handling (see
	// auth.go): repeat revoked errors for the same grant inside
	// the window neither re-log/re-invalidate nor get rescanned
	// by pool lookups. Guarded by healthMu.
	revokedBackoff map[string]revokedBackoffMark

	// Fresh/shared walk/node/find concurrency bounds (see
	// cache.go): fresh checks never singleflight-join, and
	// shared (non-fresh) checks join only per key, so without
	// semaphores a burst of distinct keys spawned unbounded
	// detached walks/fetches/scans — unbounded goroutines and
	// Drive calls lingering past caller cancellation. Fresh
	// and shared work use SEPARATE semaphores so a shared
	// burst can neither starve nor deadlock the fresh
	// (pre-mutation) checks. Lazily initialized (test pools
	// are built as struct literals) under freshSemMu.
	freshSemMu    sync.Mutex
	freshWalkSem  chan struct{}
	freshNodeSem  chan struct{}
	sharedWalkSem chan struct{}
	sharedNodeSem chan struct{}
	findScanSem   chan struct{}
}

// NewPool creates an empty pool.
func NewPool(cfg *config.Config) *Pool {
	return &Pool{
		cfg:                  cfg,
		clients:              map[string]*gdrive.Service{},
		oauthSet:             map[string]bool{},
		oauthTokenFP:         map[string]string{},
		grantFP:              map[string]string{},
		statusRoundSem:       make(chan struct{}, maxStorageStatusRounds),
		ancestry:             map[accountNodeKey]ancestryEntry{},
		ancestrySeq:          map[accountNodeKey]uint64{},
		ancestryCalls:        map[ancestryCallKey]*ancestryCall{},
		meta:                 map[accountNodeKey]metaEntry{},
		metaSeq:              map[accountNodeKey]uint64{},
		nodeCalls:            map[nodeCallKey]*nodeCall{},
		quota:                map[string]quotaEntry{},
		quotaProbeSeq:        map[string]uint64{},
		quotaAcctGen:         map[string]uint64{},
		quotaCalls:           map[quotaCallKey]*quotaCall{},
		quotaInvalidateAt:    map[string]quotaInvalidateMark{},
		quotaBackoff:         map[string]quotaBackoffEntry{},
		quotaBackoffClearGen: map[string]uint64{},
		refreshSem:           make(chan struct{}, 1),
		reserved:             map[string]int64{},
		pendingDeductions:    map[string]pendingDeductionList{},
		health:               map[string]accountHealth{},
		healthGen:            map[string]uint64{},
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

// PoolLoadStatus is the handler-facing load/degraded state.
type PoolLoadStatus struct {
	// ReloadDirty mirrors ReloadDirty: the last Load did not
	// complete cleanly (hard failure or degraded snapshot).
	ReloadDirty bool
	// Degraded reports that the INSTALLED snapshot is a degraded
	// one (some accounts/files were skipped) and no clean Load
	// has replaced it since. A cancelled/hard-failed Load that
	// retained the degraded snapshot keeps Degraded true; only a
	// successful clean swap clears it.
	Degraded bool
	// LastDegradedLoadAt is when the installed degraded snapshot
	// was loaded; zero when Degraded is false.
	LastDegradedLoadAt time.Time
}

// LoadStatus returns the current PoolLoadStatus.
func (p *Pool) LoadStatus() PoolLoadStatus {
	// Dirty and degraded are read as one pair under refreshMu
	// (recordLoadOutcome stores both there): reading the atomic
	// dirty flag separately could pair a fresh dirty verdict
	// with the previous degraded timestamp (or vice versa).
	p.refreshMu.Lock()
	lastDegraded := p.lastDegradedRefresh
	dirty := p.reloadDirty.Load()
	p.refreshMu.Unlock()
	st := PoolLoadStatus{ReloadDirty: dirty}
	if dirty && !lastDegraded.IsZero() {
		st.Degraded = true
		st.LastDegradedLoadAt = lastDegraded
	}
	return st
}

func (p *Pool) Load(ctx context.Context) error {
	// Bounded lock wait: the detached reload budget (90s) must
	// bound the whole call, including queueing behind a stuck
	// loadMu/tokenMu holder (fsync stall), not just construction.
	if err := lockMutexCtx(ctx, &p.loadMu); err != nil {
		// Never attempted: dirty is set (the mutation that
		// prompted this Load may not be pooled, so a re-save
		// must retry) but the degraded mark/suppression is
		// untouched — a queued caller cancelling must not
		// re-arm or clear state describing the installed
		// snapshot.
		p.recordLoadOutcome(err, false)
		return err
	}
	// reloadDirty is stored while loadMu is still held: storing it
	// after load() released the lock let a concurrent Load finish
	// and store its own verdict first, so the flag could end up
	// describing whichever goroutine was scheduled last instead of
	// the snapshot actually installed (false-clean defeated the
	// credential re-save retry).
	err := p.loadLocked(ctx)
	p.recordLoadOutcome(err, true)
	p.loadMu.Unlock()
	return err
}

// recordLoadOutcome tracks the degraded-snapshot state for
// ReloadThrottled's anti-thrash cooldown: a degraded Load DID
// install its snapshot, so repeat throttled reloads are
// suppressed for refreshCooldown (unless the token store
// changes). Only a successful CLEAN swap clears the mark: a
// cancelled or hard-failed Load installs nothing, so the
// degraded snapshot is still the live one and its suppression
// (and LoadStatus degraded surfacing) must survive it —
// clearing on any non-degraded error let one cancelled reload
// re-arm the degraded-repeat thrash and report the pool as
// merely dirty while the degraded snapshot was still serving.
func (p *Pool) recordLoadOutcome(err error, attempted bool) {
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()
	// reloadDirty stores inside refreshMu so LoadStatus reads
	// the dirty/degraded pair atomically.
	p.reloadDirty.Store(err != nil)
	switch {
	case errors.Is(err, ErrPoolLoadDegraded):
		p.lastDegradedRefresh = time.Now()
		p.degradedStoreGen = p.tokenStoreGen.Load()
	case err == nil:
		p.lastDegradedRefresh = time.Time{}
	default:
		// Hard failure / cancellation: previous snapshot (possibly
		// the degraded one) retained; keep its mark. An ATTEMPTED
		// load re-arms the suppression (timestamp + current
		// token-store generation): after a token-store change
		// bypassed the cooldown and the retry hard-failed, the
		// old generation no longer matched, so every later
		// throttled reload bypassed suppression again and
		// thrashed on the fail cooldown. A further store change
		// still bypasses the re-armed suppression.
		if attempted && !p.lastDegradedRefresh.IsZero() &&
			p.tokenStoreGen.Load() != p.degradedStoreGen {
			p.lastDegradedRefresh = time.Now()
			p.degradedStoreGen = p.tokenStoreGen.Load()
		}
	}
}

// lockMutexCtx acquires mu, giving up when ctx ends. A
// cancellable context without a deadline is still honoured
// (the old deadline-only check blocked past cancellation on a
// plain WithCancel context); only a context that can never be
// cancelled (Done() == nil, e.g. Background at startup) takes
// the plain blocking path. Cancellation is re-checked after a
// successful TryLock: a cancel landing between the failed
// TryLock and the next poll must not hand the caller a lock it
// no longer wants (it would proceed past its own deadline).
func lockMutexCtx(ctx context.Context, mu *sync.Mutex) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if mu.TryLock() {
		if err := ctx.Err(); err != nil {
			mu.Unlock()
			return err
		}
		return nil
	}
	if ctx.Done() == nil {
		mu.Lock()
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Millisecond):
		}
		if mu.TryLock() {
			if err := ctx.Err(); err != nil {
				mu.Unlock()
				return err
			}
			return nil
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
	// resealNeeded is computed during the single token-store
	// decrypt below, so ensureTokensEncrypted does not re-read
	// and re-decrypt the whole store on every Load just to
	// discover it is already bound-sealed.
	resealNeeded := false
	// snapshotIdentical: the swapped snapshot has the same
	// accounts (order included), kinds and grant fingerprints
	// as the previous one, so every cache keyed by account/file
	// is still valid and ClearCaches would only force a
	// pool-wide re-probe (the degraded-repeat thrash).
	snapshotIdentical := false
	// Previous snapshot for client reuse: an unchanged grant
	// (same fingerprint, same kind) keeps its existing client,
	// preserving its cached access token instead of rebuilding
	// the token source (and forcing a refresh) on every Load.
	p.mu.RLock()
	prevClients := make(map[string]*gdrive.Service, len(p.clients))
	for email, svc := range p.clients {
		prevClients[email] = svc
	}
	prevGrantFP := make(map[string]string, len(p.grantFP))
	for email, fp := range p.grantFP {
		prevGrantFP[email] = fp
	}
	prevOAuth := make(map[string]bool, len(p.oauthSet))
	for email, v := range p.oauthSet {
		prevOAuth[email] = v
	}
	p.mu.RUnlock()
	reuseClient := func(email, fp string, oauth bool) *gdrive.Service {
		if fp != "" && prevGrantFP[email] == fp && prevOAuth[email] == oauth {
			return prevClients[email]
		}
		return nil
	}
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		partial = nil
		storeGen := p.tokenStoreGen.Load()
		tokens, undecryptable, reseal, droppedAccounts, err := p.readTokensWithSkipped(ctx)
		resealNeeded = reseal
		if err != nil {
			return err
		}
		if undecryptable > 0 {
			partial = append(partial, fmt.Sprintf("%d undecryptable token record(s) skipped", undecryptable))
		}
		if droppedAccounts > 0 {
			log.Printf("Token store has more than %d OAuth accounts; pooling the first %d in sorted order and ignoring %d — remove stray accounts from oauth_tokens.json", maxOAuthAccounts, maxOAuthAccounts, droppedAccounts)
			partial = append(partial, fmt.Sprintf("more than %d OAuth accounts: %d past the cap ignored", maxOAuthAccounts, droppedAccounts))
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

		if names, truncated, scanErr := scanCredentialsDir(dir); scanErr == nil || truncated {
			if truncated && scanErr != nil {
				// Mid-scan ReadDir failure: the candidates
				// below are only those seen before the error
				// (not a sorted prefix of the whole dir).
				// Install them as a DEGRADED snapshot — the
				// old code swallowed the error and installed
				// a clean snapshot silently missing every
				// service account past the failure point.
				log.Printf("Credentials directory scan failed partway (%s); service accounts past the failure point are not pooled until a clean reload", errStatusForLog(scanErr))
				partial = append(partial, "credentials directory scan incomplete: "+errStatusForLog(scanErr))
			} else if truncated {
				log.Printf("Credentials directory has more than %d entries; scan stopped early — remove stray files from credentials/", maxCredentialsScanEntries)
				partial = append(partial, "credentials directory too large; scan stopped early")
			}
			// Deterministic scan order (sorted candidate names)
			// so duplicate resolution below — first file wins —
			// never depends on filesystem order.
			// First file wins for a duplicated service-account
			// email: silently letting the last file overwrite
			// the client made the pooled credential depend on
			// scan order with no trace of the shadowed file.
			saSource := map[string]string{}
			candidates := 0
			for _, name := range names {
				// Caller gone mid-scan: stop parsing/building
				// instead of finishing a snapshot nobody will
				// swap in (the pre-swap ctx check caught it only
				// after the whole scan).
				if err := ctx.Err(); err != nil {
					cancel()
					return err
				}
				candidates++
				if candidates > maxCredentialsFiles {
					if candidates == maxCredentialsFiles+1 {
						log.Printf("Credentials directory has more than %d service-account candidate files; ignoring the rest (sorted order) — remove stray .json files from credentials/", maxCredentialsFiles)
						partial = append(partial, fmt.Sprintf("more than %d service account files in credentials directory; extras ignored", maxCredentialsFiles))
					}
					continue
				}
				cand := p.parseServiceAccountCandidate(filepath.Join(dir, name))
				if cand.failed {
					partial = append(partial, "service account file "+safeKeyForLog(name)+" failed to load")
				}
				if !cand.ok {
					continue
				}
				email := cand.email
				if kept, dup := saSource[email]; dup {
					// A shadowed duplicate is degraded, not a
					// silent skip: one of the operator's files
					// is being ignored and the pooled key may
					// not be the one they think it is.
					log.Printf("Duplicate service account %s: keeping %s, ignoring %s (delete or rename one of the files to silence this)", logRef(email), safeKeyForLog(kept), safeKeyForLog(name))
					partial = append(partial, "duplicate service account "+logRef(email)+" in "+safeKeyForLog(name)+" shadowed by "+safeKeyForLog(kept))
					continue
				}
				svc := reuseClient(email, cand.fp, false)
				if svc == nil {
					svc = p.buildServiceAccountClient(constructCtx, cand)
				}
				if svc == nil {
					partial = append(partial, "service account file "+safeKeyForLog(name)+" failed to load")
					continue
				}
				saSource[email] = name
				if _, dup := clients[email]; !dup {
					emails = append(emails, email)
				}
				clients[email] = svc
				grantFP[email] = cand.fp
			}
		} else if !os.IsNotExist(scanErr) {
			// Credentials dir could not even be opened: abort
			// without swapping. Installing the snapshot built
			// here would silently drop every service account;
			// the previous pool and the dirty flag are the
			// honest state. (A mid-scan error takes the
			// truncated/degraded path above instead.)
			cancel()
			return fmt.Errorf("reading credentials directory: %s", errStatusForLog(scanErr))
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
		oauthAccounts := normalizedTokenAccounts(tokens)
		if len(oauthAccounts) > maxOAuthAccounts {
			// Deterministic sorted-email prefix pools; the rest
			// are skipped as degraded (records stay on disk),
			// mirroring the service-account file cap above.
			log.Printf("Token store has %d OAuth accounts, more than the %d cap; pooling the first %d in sorted order and ignoring the rest — remove stray accounts from oauth_tokens.json", len(oauthAccounts), maxOAuthAccounts, maxOAuthAccounts)
			partial = append(partial, fmt.Sprintf("more than %d OAuth accounts in token store; extras ignored", maxOAuthAccounts))
			oauthAccounts = oauthAccounts[:maxOAuthAccounts]
		}
		for _, acct := range oauthAccounts {
			if err := ctx.Err(); err != nil {
				cancel()
				return err
			}
			built := false
			degenerate := false
			for _, rec := range acct.records {
				if isDegenerateTokenRecord(rec) {
					// No refresh token and no access token: the
					// record can never authenticate. Pooling it
					// showed a live account that only ever
					// failed; skip it (a usable variant may
					// still win) and surface the degradation.
					degenerate = true
					continue
				}
				fp := p.oauthGrantFingerprint(rec)
				svc := reuseClient(acct.email, fp, true)
				if svc == nil {
					svc = p.loadOAuthClient(constructCtx, acct.email, rec)
				}
				if svc == nil {
					continue
				}
				if _, dup := clients[acct.email]; !dup {
					emails = append(emails, acct.email)
				}
				clients[acct.email] = svc
				oauthSet[acct.email] = true
				tokenFP[acct.email] = oauthTokenFingerprint(rec)
				grantFP[acct.email] = fp
				built = true
				break
			}
			if !built {
				if degenerate {
					partial = append(partial, "OAuth account "+logRef(acct.email)+" has no refresh or access token (degenerate record); reconnect it")
				} else {
					partial = append(partial, "OAuth account "+logRef(acct.email)+" failed to build a client")
				}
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
		snapshotIdentical = sameSnapshot(p.emails, p.oauthSet, oldGrantFP, emails, oauthSet, grantFP)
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
		// Prune per-account health bookkeeping for accounts
		// no longer pooled, so the maps stay proportional to
		// the pool instead of every account ever seen.
		// revokedBackoff entries for removed accounts are
		// dead weight (lookups only consult pooled stamps).
		for email := range p.revokedBackoff {
			if _, ok := clients[email]; !ok {
				delete(p.revokedBackoff, email)
			}
		}
		// healthGen tombstones for removed accounts cannot
		// simply be deleted: a stamp captured while the
		// account was pooled (generation possibly 0) would
		// match the absent entry again if the account
		// reappeared. Only past account scale, prune them
		// together with an epoch bump, which invalidates
		// every outstanding stamp regardless of generation
		// (in-flight probes fail closed and retry) — the
		// same trade ClearAllHealth makes.
		p.pruneHealthGenLocked(func(email string) bool {
			_, ok := clients[email]
			return ok
		})
		p.healthMu.Unlock()
		// Account set changed (connect/reconnect/remove): cached
		// quotas, ancestry verdicts and lookups may reference dead
		// or removed clients. ClearCaches runs INSIDE the swap
		// lock (tokenMu -> mu -> cache mutexes; no cache path takes
		// mu/tokenMu), before the new snapshot becomes visible to
		// client acquisition: clearing after the unlock left a
		// window where new-grant callers were served old-grant
		// cache entries and joined old-grant singleflight probes/
		// walks. ClearCaches also detaches any in-flight
		// StorageStatus round and bumps cacheEpoch, so a hit read
		// just before the clear is re-read, not returned. An
		// identical snapshot (same emails/kinds/grant fingerprints
		// — the common degraded repeat and no-change reload) keeps
		// every cache: clearing forced a pool-wide quota re-probe
		// and lookup re-scan for a snapshot that did not change.
		if !snapshotIdentical {
			p.ClearCaches()
		}
		p.mu.Unlock()
		p.tokenMu.Unlock()
		break
	}

	// Migrate a legacy plaintext token store in place (no-op once
	// encrypted; resealNeeded came from the decrypt above).
	if err := p.ensureTokensEncryptedKnown(ctx, resealNeeded); err != nil {
		logErr("Failed to encrypt OAuth tokens:", err)
		partial = append(partial, "token reseal failed: "+errStatusForLog(err))
	}
	if len(partial) > 0 {
		return fmt.Errorf("%w: %s", ErrPoolLoadDegraded, strings.Join(partial, "; "))
	}
	return nil
}

// sameSnapshot reports whether two pool snapshots are identical
// for cache purposes: same emails in the same order, same
// OAuth/service-account kind per account, same grant fingerprint
// per account.
func sameSnapshot(oldEmails []string, oldOAuth map[string]bool, oldFP map[string]string,
	newEmails []string, newOAuth map[string]bool, newFP map[string]string) bool {
	if len(oldEmails) != len(newEmails) || len(oldFP) != len(newFP) {
		return false
	}
	for i, email := range oldEmails {
		if newEmails[i] != email || oldOAuth[email] != newOAuth[email] || oldFP[email] != newFP[email] {
			return false
		}
	}
	return true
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
	seed := seedRefreshToken(rec)
	if seed == "" {
		seed = seedAccessToken(rec)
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
	// Round 34 low: cap the per-key log spam -- a token store
	// stuffed with thousands of unusable keys previously
	// logged one long line each on every Load.
	const maxUnusableKeyLogs = 8
	for i, raw := range skipped {
		if i >= maxUnusableKeyLogs {
			log.Printf("Skipping %d more OAuth accounts with unusable token-store keys (same fix as above)", len(skipped)-maxUnusableKeyLogs)
			break
		}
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
		if len(variants) > 1 {
			sort.Slice(variants, func(i, j int) bool {
				ti, tj := tokenKeyTier(email, variants[i].raw), tokenKeyTier(email, variants[j].raw)
				if ti != tj {
					return ti < tj
				}
				return variants[i].raw < variants[j].raw
			})
		}
		// Round 34 low: cap spelling variants tried per
		// account -- thousands of case/whitespace variants
		// of one email previously each got a client-build
		// attempt (and decryption) on every Load. The
		// canonical-first ordering keeps the freshest
		// grants; extras stay on disk untouched.
		const maxTokenVariantsPerAccount = 4
		if len(variants) > maxTokenVariantsPerAccount {
			log.Printf("OAuth account %s has %d token-store key variants; trying the first %d and ignoring the rest -- remove stray variants from oauth_tokens.json", logRef(email), len(variants), maxTokenVariantsPerAccount)
			variants = variants[:maxTokenVariantsPerAccount]
		}
		acct := tokenAccountCandidates{email: email, records: make([]TokenRecord, len(variants))}
		for i, v := range variants {
			acct.records[i] = v.rec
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
	cand := p.parseServiceAccountCandidate(path)
	if !cand.ok {
		return nil, "", "", cand.failed
	}
	svc := p.buildServiceAccountClient(ctx, cand)
	if svc == nil {
		return nil, "", "", true
	}
	return svc, cand.email, cand.fp, false
}

// saCandidate is one parsed service-account file, before client
// construction: Load parses first so a shadowed duplicate is
// degraded without building (and discarding) its client, and an
// unchanged grant reuses the pooled client.
type saCandidate struct {
	data   []byte // canonicalized credential JSON
	email  string
	fp     string
	ok     bool // usable service account
	failed bool // real failure (degraded), vs intentional skip
}

func (p *Pool) parseServiceAccountCandidate(path string) saCandidate {
	data, err := ReadServiceAccountCandidate(path)
	if err != nil {
		log.Printf("Failed to load the service account from %s: %s", safeKeyForLog(filepath.Base(path)), errStatusForLog(err))
		return saCandidate{failed: true}
	}
	var creds struct {
		Type         string `json:"type"`
		PrivateKey   string `json:"private_key"`
		PrivateKeyID string `json:"private_key_id"`
		ClientEmail  string `json:"client_email"`
	}
	if err := json.Unmarshal(data, &creds); err != nil {
		log.Printf("Failed to load the service account from %s: %s", safeKeyForLog(filepath.Base(path)), errStatusForLog(err))
		return saCandidate{failed: true}
	}
	template := strings.Contains(creds.PrivateKey, "YOUR_PRIVATE_KEY")
	if creds.Type != "service_account" {
		// A service-account-shaped file (private_key and/or
		// client_email present) whose type is not exactly
		// "service_account" is almost certainly a typo'd or
		// hand-edited service account the operator expects to
		// pool: degraded, with the fix in the log. Genuinely
		// unrelated JSON (authorized_user ADC files, app
		// config) carries neither field and stays an
		// intentional silent skip, as does a template file.
		if !template && (creds.PrivateKey != "" || creds.ClientEmail != "") {
			log.Printf("Skipping %s: type is %s, not \"service_account\", but the file carries service-account fields (private_key/client_email); fix the type to pool it", safeKeyForLog(filepath.Base(path)), safeKeyForLog(creds.Type))
			return saCandidate{failed: true}
		}
		return saCandidate{}
	}
	if template || creds.PrivateKey == "" {
		log.Printf("Skipping template/empty service account: %s", safeKeyForLog(creds.ClientEmail))
		return saCandidate{}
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
		return saCandidate{failed: true}
	}
	if email != creds.ClientEmail {
		log.Printf("Service account in %s has a non-canonical client_email; using %s (fix the file to silence this and to allow backup export)", safeKeyForLog(filepath.Base(path)), logRef(email))
		data = canonData
	}
	// Grant identity: hash of the canonical credential JSON
	// (never the key itself), so rotating the SA key — or any
	// other credential field the client is built from, e.g.
	// token_uri — is a new grant for health and client-reuse
	// purposes. Field order in the file does not matter for a
	// Google-issued file; a hand-reordered file is a new
	// identity once, which only bumps health generation.
	// Stream into the hash: appending the whole credential
	// JSON (private key included) to a prefix copied it on
	// every Load for no reason.
	h := sha256.New()
	_, _ = io.WriteString(h, "sa\x00"+email+"\x00")
	_, _ = h.Write(data)
	return saCandidate{data: data, email: email, fp: hex.EncodeToString(h.Sum(nil)), ok: true}
}

// buildServiceAccountClient constructs the Drive client for a
// parsed candidate; nil on failure (logged).
func (p *Pool) buildServiceAccountClient(ctx context.Context, cand saCandidate) *gdrive.Service {
	// Background-lifetime, not the construction ctx: the
	// credential's token source captures it for every future
	// refresh. The HTTP client inside bounds each token request.
	googleCreds, err := google.CredentialsFromJSON(OAuthHTTPContext(), cand.data, gdrive.DriveScope)
	if err != nil {
		log.Printf("Failed to build an auth client from the service account: %s", errStatusForLog(err))
		return nil
	}
	svc, err := NewDriveService(ctx, googleCreds.TokenSource)
	if err != nil {
		log.Printf("Failed to build an auth client from the service account: %s", errStatusForLog(err))
		return nil
	}
	log.Printf("Loaded service account: %s", logRef(cand.email))
	return svc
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

// seedRefreshToken / seedAccessToken are the one trimming rule
// for stored OAuth tokens: whitespace/U+FEFF padding (a
// hand-edited store) is stripped, exactly like client_id
// (oauthClientID). Google-issued tokens carry no such padding,
// so this only repairs hand edits. Degenerate detection,
// client seeding, grant fingerprinting and the rotation CAS
// all judge the SAME trimmed value: previously degenerate
// detection trimmed but seeding did not, so a whitespace-only
// refresh token beside a real access token pooled a client
// seeded with "   " (and the access token was never seeded),
// and a padded real refresh token was sent to Google verbatim.
func seedRefreshToken(rec TokenRecord) string {
	return config.TrimIdentifier(rec.RefreshToken)
}

func seedAccessToken(rec TokenRecord) string {
	return config.TrimIdentifier(rec.Token)
}

// isDegenerateTokenRecord reports whether a record carries no
// usable credential at all: neither a refresh token nor an
// access token (whitespace/U+FEFF-only counts as absent). Such a
// record can never authenticate; Load skips it as degraded
// instead of pooling a permanently failing account. A record
// with only an access token is NOT degenerate (best-effort
// until it expires, as before).
func isDegenerateTokenRecord(rec TokenRecord) bool {
	return seedRefreshToken(rec) == "" && seedAccessToken(rec) == ""
}

// loadOAuthClient builds an auto-refreshing OAuth2 Drive client (parity with
// oauth2Client.setCredentials({refresh_token, access_token})).
func (p *Pool) loadOAuthClient(ctx context.Context, email string, rec TokenRecord) *gdrive.Service {
	if isDegenerateTokenRecord(rec) {
		log.Printf("Skipping OAuth account %s: record has no refresh or access token; reconnect it", logRef(email))
		return nil
	}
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
	refreshToken := seedRefreshToken(rec)
	tok := &oauth2.Token{RefreshToken: refreshToken}
	if refreshToken == "" {
		// Access-token-only entry: best-effort with the bare
		// access token (trimmed the same way).
		tok.AccessToken = seedAccessToken(rec)
	}
	// Background-lifetime for the token source (it captures the ctx
	// for future refreshes; the HTTP client inside bounds each
	// refresh request); the wrapper persists rotated refresh tokens
	// so a rotation is never lost when the process restarts.
	source := &persistingTokenSource{
		pool:    p,
		email:   email,
		inner:   conf.TokenSource(OAuthHTTPContext(), tok),
		current: refreshToken,
	}
	svc, err := NewDriveService(ctx, source)
	if err != nil {
		log.Printf("Failed to load OAuth2 account %s: %s", logRef(email), errStatusForLog(err))
		return nil
	}
	log.Printf("Loaded OAuth2 account: %s", logRef(email))
	return svc
}
