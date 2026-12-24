package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/drive"
)

// StorageStatus mirrors GET /api/storage/status: quota
// list for the whole pool; requires the admin Bearer token (wired at route).
func StorageStatus(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, stale := pool.StorageStatusStale(r.Context())
		if status == nil {
			// Caller cancelled while the shared probe round ran; the
			// round continues detached for other callers.
			return
		}
		// Degraded-pool surfacing (round 9 M8): the body stays
		// the bare quota array the panel parses strictly (a
		// wrapper object would read as malformed), so stale /
		// degraded / dirty ride headers alongside the per-row
		// stale flag. A degraded snapshot may be MISSING
		// accounts entirely, so its rows must not verify as a
		// clean complete pool: it also sets the stale header
		// the panel already honours.
		loadStatus := pool.LoadStatus()
		if loadStatus.Degraded {
			w.Header().Set("X-Pool-Reload-Degraded", "true")
		}
		if loadStatus.ReloadDirty {
			w.Header().Set("X-Reload-Dirty", "true")
		}
		if stale || loadStatus.Degraded || loadStatus.ReloadDirty {
			// Superseded-round rows (also flagged per-row) or
			// an incomplete account set: never present them
			// as fresh numbers.
			w.Header().Set("X-Storage-Status-Stale", "true")
		}
		writeJSON(w, http.StatusOK, status)
	})
}

// accountGrantMu serializes grant capture+delete+revoke
// (DeleteAccount) against grant store (OAuth callback reconnect)
// WITHOUT holding the config write lock across the Google revoke
// network call: a reconnect either stores before the delete
// captures its grant (deleted+revoked as part of the delete) or
// stores after the revoke completed (live grant). Lock order:
// accountGrantMu -> LockWrites -> tokenMu, everywhere.
// grantMutex is a channel semaphore with mutex-shaped
// Lock/Unlock so context-cancellable acquisition
// (lockAccountGrantMuContext) waits on the channel instead
// of polling TryLock every 2ms.
type grantMutex struct{ ch chan struct{} }

func (g *grantMutex) Lock()   { g.ch <- struct{}{} }
func (g *grantMutex) Unlock() { <-g.ch }

var accountGrantMu = &grantMutex{ch: make(chan struct{}, 1)}

// revokedGrantTokens remembers hashes of grant tokens a
// DeleteAccount revoke just killed, for a short window. The
// grantMu alone serializes store-vs-revoke, but a reconnect
// EXCHANGE that ran concurrently can return the very refresh
// token being revoked (Google reissues the same token for a
// still-live grant) and store it after the revoke completes —
// a pooled-but-dead grant reported as success. The callback
// checks this denylist under accountGrantMu before storing;
// import takes accountGrantMu so it cannot install tokens
// mid-revoke either. Hashes only, never the tokens; entries
// expire so a deliberate reconnect after the window (which
// mints a fresh token once the old grant is gone) is unaffected.
var revokedGrantTokens = struct {
	sync.Mutex
	byHash map[string]time.Time
}{byHash: map[string]time.Time{}}

const revokedGrantTokenTTL = 15 * time.Minute

// trimGrantToken strips whitespace/FEFF padding (round 9):
// the pool seeds trimmed tokens, so capture/hash/revoke must
// normalize the same way or a padded stored token evades the
// denylist and Google rejects the padded revoke.
func trimGrantToken(token string) string {
	return strings.Trim(strings.TrimSpace(token), "\ufeff")
}

func grantTokenHash(token string) string {
	sum := sha256.Sum256([]byte(trimGrantToken(token)))
	return hex.EncodeToString(sum[:])
}

func rememberRevokedGrantTokens(tokens ...string) {
	now := time.Now()
	revokedGrantTokens.Lock()
	defer revokedGrantTokens.Unlock()
	for hash, exp := range revokedGrantTokens.byHash {
		if now.After(exp) {
			delete(revokedGrantTokens.byHash, hash)
		}
	}
	for _, token := range tokens {
		if trimGrantToken(token) != "" {
			revokedGrantTokens.byHash[grantTokenHash(token)] = now.Add(revokedGrantTokenTTL)
		}
	}
}

func grantTokenRecentlyRevoked(tokens ...string) bool {
	now := time.Now()
	revokedGrantTokens.Lock()
	defer revokedGrantTokens.Unlock()
	for _, token := range tokens {
		if trimGrantToken(token) == "" {
			continue
		}
		if exp, ok := revokedGrantTokens.byHash[grantTokenHash(token)]; ok && now.Before(exp) {
			return true
		}
	}
	return false
}

// deleteAccountLockWait bounds DeleteAccount's wait for the
// grant + config-write locks (round 10): the holder may be a
// revoke (15s Google timeout) or a backup import, and a queued
// delete previously waited unboundedly — including after its
// client disconnected, then mutated state for a gone caller.
// A var so tests can shrink it.
var deleteAccountLockWait = 30 * time.Second

// lockAccountGrantMuContext takes accountGrantMu, honouring
// ctx while waiting (backup import: a delete revoke can hold
// it for the Google revoke timeout, and a disconnected import
// must not queue behind it). Lock order stays
// accountGrantMu -> LockWrites -> tokenMu.
func lockAccountGrantMuContext(ctx context.Context) (func(), bool) {
	select {
	case accountGrantMu.ch <- struct{}{}:
		return accountGrantMu.Unlock, true
	case <-ctx.Done():
		return nil, false
	}
}

// DeleteAccount mirrors DELETE /api/storage/accounts/:email:
// removes only the locally stored credentials, never the Google
// account. A service-account file for the same email is removed in
// the same step-up-bound operation: deleting only the OAuth grant
// would leave the account pooled via the service account, looking
// exactly like the removal silently failed (or worse, like it
// succeeded while access remained).
// Requires step-up proof via the X-Step-Up-Password-B64 / X-Step-Up-Totp
// headers, BOTH factors when TOTP is enabled (a stolen session
// alone must not be able to strip pool
// accounts) and audit-logs the removal.
func DeleteAccount(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if journalPendingBlock(cfg, w) {
			return
		}
		email := drive.NormalizeAccountEmail(r.PathValue("email"))

		if email == "" || len(email) > 320 {
			writeErr(w, http.StatusBadRequest, "Invalid account email.")
			return
		}
		// A normalized-but-invalid address (Cf/zero-width chars,
		// internal space, no @) is NOT rejected outright: such a
		// hand-edited token-store key or SA file is exactly what
		// the admin needs to delete, and rejecting it here made
		// the record undeletable via the panel (it also blocks
		// backup export). The operation is step-up-bound below,
		// matches only records whose normalized key equals this
		// exact address, and 404s when nothing matches — so an
		// arbitrary invalid string deletes nothing. Audit/log
		// output strips control characters (auditLog) and the
		// success log line below uses %q.
		// Snapshot step-up proof BEFORE any lock (bcrypt must
		// not stall config writers), confirmed under the locks
		// below: journal state, session validity and credential
		// generation rechecked there, TOTP consumed only then.
		proof, ok := verifyStepUpDeferred(cfg, w, r, nil, stepUpBoth)
		if !ok {
			return
		}
		// Context-aware lock waits (round 10): bounded by the
		// request context (client disconnect abandons the
		// queue) and deleteAccountLockWait overall. The TOTP
		// is only consumed in confirmLocked below, so giving
		// up here burns nothing.
		lockCtx, lockCancel := context.WithTimeout(r.Context(), deleteAccountLockWait)
		grantUnlock, grantOK := lockAccountGrantMuContext(lockCtx)
		if !grantOK {
			lockCancel()
			if r.Context().Err() == nil {
				writeErr(w, http.StatusServiceUnavailable, "Another account operation is in progress. Try again shortly.")
			}
			return
		}
		grantLocked := true
		unlockGrant := func() {
			if grantLocked {
				grantLocked = false
				grantUnlock()
			}
		}
		defer unlockGrant()
		// Round 13 low (scan bound / lock scope): scan the
		// credentials directory read-only under accountGrantMu
		// ONLY — it serializes against import/callback
		// installing new grants, so the matched set cannot grow
		// behind us — instead of holding the config-write lock
		// across the whole bounded scan. A scan failure here
		// also burns no step-up proof (confirmLocked is below).
		// The scan fails closed: if the directory cannot be
		// read (other than simply absent), a .json candidate
		// cannot be read, or a scan bound is exceeded, we
		// cannot prove no same-email service account would
		// survive the deletion, so the whole removal aborts
		// with 500 — OAuth grant kept and not revoked — instead
		// of reporting success while access silently remains.
		matchedSA, scanErr := scanServiceAccountsForDeleteDir(cfg.CredentialsDir(), email)
		if scanErr != nil {
			lockCancel()
			log.Printf("Failed to scan stored account credentials for removal: %s", logErrStatus(scanErr))
			writeErr(w, http.StatusInternalServerError, "Failed to update stored account credentials.")
			return
		}
		unlockWrites, lockErr := cfg.LockWritesContext(lockCtx)
		lockCancel()
		if lockErr != nil {
			if r.Context().Err() == nil {
				writeErr(w, http.StatusServiceUnavailable, "Another account operation is in progress. Try again shortly.")
			}
			return
		}
		if r.Context().Err() != nil {
			// Disconnected while queueing (the locks were
			// free enough to take anyway): do not consume
			// the step-up proof or mutate for a gone caller.
			unlockWrites()
			return
		}
		if !proof.confirmLocked(cfg, w, r) {
			unlockWrites()
			return
		}

		// Stage the matched service-account files aside by
		// rename, under the write lock and the step-up proof
		// (re-validated at staging): if the token mutation then
		// fails, they are renamed back and nothing is lost; on
		// success the staged copies are deleted. A service-
		// account-only account (no OAuth grant) is removable
		// the same way.
		staged, restored, serr := stageMatchedServiceAccounts(cfg.CredentialsDir(), email, matchedSA, drive.ReadServiceAccountCandidate)
		if serr != nil {
			unlockWrites()
			if restored {
				// Files were staged aside and renamed back: a
				// pool Load that ran while they were staged
				// swapped in a snapshot without this service
				// account, so reload now that the files are
				// back or the account stays lost from the
				// pool until some unrelated reload. (When
				// nothing was staged there is nothing to
				// restore, and reloading could itself drop
				// accounts if the scan failed because the
				// credentials directory is unreadable.)
				if err := reloadPoolAfterMutation(r.Context(), pool); err != nil {
					log.Printf("Google Storage pool reload after failed account removal: %s", logErrStatus(err))
				}
			}
			log.Printf("Failed to scan stored account credentials for removal: %s", logErrStatus(serr))
			writeErr(w, http.StatusInternalServerError, "Failed to update stored account credentials.")
			return
		}
		restoreStaged := func() { restoreStagedServiceAccounts(staged) }

		// Capture every case/whitespace-variant grant for a
		// best-effort revoke INSIDE the mutation, atomically with
		// deleting every variant key: a legacy store can hold the
		// same account under several spellings (Load normalizes
		// trim+lowercase, so " a@example.com " IS this account),
		// and deleting/revoking only the first or only case
		// matches would leave the other grants live in the pool.
		// Local removal still comes first — a failed revoke never
		// undoes or blocks the removal itself (see the serialized
		// revoke below for why it is not fire-and-forget).
		type grant struct{ refresh, access string }
		var grants []grant
		err := pool.MutateTokens(func(data map[string]drive.TokenRecord) error {
			found := false
			for key, rec := range data {
				if drive.NormalizeAccountEmail(key) == email {
					found = true
					grants = append(grants, grant{trimGrantToken(rec.RefreshToken), trimGrantToken(rec.Token)})
					delete(data, key)
				}
			}
			if !found {
				return &accountNotFound{}
			}
			return nil
		})
		if err != nil {
			if _, ok := err.(*accountNotFound); ok && len(staged) == 0 {
				unlockWrites()
				writeErr(w, http.StatusNotFound, "OAuth account not found in the storage pool.")
				return
			}
			if _, ok := err.(*accountNotFound); !ok {
				restoreStaged()
				unlockWrites()
				if len(staged) > 0 {
					// Same staged-window hazard as the scan
					// failure above: a concurrent pool Load
					// may have dropped the restored service
					// account from the pool snapshot.
					if lerr := reloadPoolAfterMutation(r.Context(), pool); lerr != nil {
						log.Printf("Google Storage pool reload after failed account removal: %s", logErrStatus(lerr))
					}
				}
				log.Printf("Failed to read OAuth credentials for account removal: %s", logErrStatus(err))
				writeErr(w, http.StatusInternalServerError, "Failed to update stored account credentials.")
				return
			}
			// Service-account-only account: staged removal is the
			// whole operation.
			err = nil
		}
		// Committed: delete the staged service-account copies.
		for _, st := range staged {
			_ = os.Remove(st.to)
		}
		// Release the write lock BEFORE revoking: the Google
		// revoke (up to its client timeout) must not stall
		// every config writer / TOTP consume. accountGrantMu
		// (held across capture+delete+revoke, taken by the
		// connect callback around its grant store) still
		// serializes against a fast reconnect reissuing the
		// same refresh token. Grants revoke in parallel;
		// identical tokens revoked once.
		unlockWrites()
		// Denylist the captured tokens BEFORE revoking, still
		// under accountGrantMu: a reconnect exchange running
		// concurrently may return this same refresh token,
		// and its store (serialized after this revoke) must
		// refuse it instead of pooling a dead grant.
		for _, g := range grants {
			rememberRevokedGrantTokens(g.refresh, g.access)
		}
		revoked := map[string]bool{}
		var revokeWG sync.WaitGroup
		for _, g := range grants {
			key := g.refresh + "\x00" + g.access
			if revoked[key] {
				continue
			}
			revoked[key] = true
			revokeWG.Add(1)
			go func(refresh, access string) {
				defer revokeWG.Done()
				revokeOAuthTokenFn(refresh, access)
			}(g.refresh, g.access)
		}
		revokeWG.Wait()
		unlockGrant()

		reloadErr := reloadPoolAfterMutation(r.Context(), pool)
		if reloadErr != nil && !errors.Is(reloadErr, drive.ErrPoolLoadDegraded) {
			// Credentials are gone from disk and the grant is
			// revoked, but the in-memory pool may still hold the
			// client (for a service account, its private key).
			// Never report success in that state. A DEGRADED load
			// did swap the snapshot (the deleted client is gone;
			// some other account is broken and reloadDirty stays
			// set), so it is success-with-warning, logged below.
			log.Printf("Google Storage pool reload after account removal FAILED: %s", logErrStatus(reloadErr))
			auditLog(cfg, "account_removed_reload_failed", email)
			writeErr(w, http.StatusInternalServerError, "Account credentials were removed, but the storage pool failed to reload; restart the panel to finish removal.")
			return
		}
		// Degraded success must be visible to the caller, not
		// only the server log: the deleted account is gone
		// from the swapped snapshot, but another account
		// failed to load and a reload retry is pending.
		degraded := errors.Is(reloadErr, drive.ErrPoolLoadDegraded) || pool.ReloadDirty()
		if degraded {
			log.Printf("Google Storage pool reload after account removal degraded; retry pending")
		}
		if len(staged) > 0 {
			auditLog(cfg, "account_removed", email+" (including service account)")
		} else {
			auditLog(cfg, "account_removed", email)
		}
		log.Printf("OAuth account removed from storage pool: %s", logRef(email))
		resp := map[string]interface{}{
			"message":                 "Account removed from the storage pool.",
			"email":                   email,
			"service_account_removed": len(staged) > 0,
		}
		if degraded {
			resp["pool_reload_degraded"] = true
			resp["warning"] = "Account removed, but the storage pool reload was degraded: another account failed to load and a reload retry is pending. Check the storage pool / server log."
		}
		writeJSON(w, http.StatusOK, resp)
	})
}

// stagedServiceAccount is one service-account file renamed aside
// during DeleteAccount (from = original path, to = staged path).
type stagedServiceAccount struct{ from, to string }

// restoreStagedServiceAccounts renames staged files back to their
// original paths (best effort, like the staging itself).
func restoreStagedServiceAccounts(staged []stagedServiceAccount) {
	for _, st := range staged {
		_ = os.Rename(st.to, st.from)
	}
}

// Credential-scan bounds (round 13 low): the credentials
// directory normally holds a handful of files, but the scan
// previously read every .json candidate with no count/byte
// bound while holding the grant + config-write locks — a
// directory stuffed with candidates (or a huge one) stalled
// every config writer for the whole scan. The scan is now
// bounded (entries read in batches, candidate count, total
// bytes; exceeding a bound fails closed like an unreadable
// candidate) and split from staging: DeleteAccount scans
// read-only under accountGrantMu only (which serializes
// against import/callback installing new grants), then stages
// just the matched files under the write lock after the
// step-up proof is confirmed. Vars so tests can shrink them.
var (
	maxCredentialScanEntries    = 4096
	maxCredentialScanCandidates = 1024
	maxCredentialScanBytes      = int64(16 << 20)
)

// scanServiceAccountsForDelete reads the credentials directory
// in batches via nextBatch (nil, nil = exhausted) and returns
// the paths of service-account files belonging to email
// (case-folded). A missing directory is not an error (nothing
// to stage; the token mutation decides the outcome); every
// other read failure — the directory itself, any .json
// candidate that might be the same-email service account, or
// a scan bound — is, so the caller aborts rather than report
// success while access silently remains pooled.
func scanServiceAccountsForDelete(dir, email string,
	nextBatch func() ([]os.DirEntry, error),
	readFile func(string) ([]byte, error)) ([]string, error) {
	var matched []string
	entriesSeen, candidatesSeen := 0, 0
	var bytesSeen int64
	for {
		entries, err := nextBatch()
		if err != nil {
			if os.IsNotExist(err) {
				return matched, nil
			}
			return nil, fmt.Errorf("reading credentials directory: %w", err)
		}
		if len(entries) == 0 {
			return matched, nil
		}
		for _, entry := range entries {
			entriesSeen++
			if entriesSeen > maxCredentialScanEntries {
				return nil, fmt.Errorf("credentials directory has more than %d entries; refusing to scan unbounded", maxCredentialScanEntries)
			}
			name := entry.Name()
			if entry.IsDir() || !drive.IsServiceAccountCandidateFilename(name) {
				continue
			}
			candidatesSeen++
			if candidatesSeen > maxCredentialScanCandidates {
				return nil, fmt.Errorf("credentials directory has more than %d service-account candidates; refusing to scan unbounded", maxCredentialScanCandidates)
			}
			path := filepath.Join(dir, name)
			data, ferr := readFile(path)
			if ferr != nil {
				return nil, fmt.Errorf("reading credential file %s: %w", name, ferr)
			}
			bytesSeen += int64(len(data))
			if bytesSeen > maxCredentialScanBytes {
				return nil, fmt.Errorf("service-account candidates exceed %d bytes in total; refusing to scan unbounded", maxCredentialScanBytes)
			}
			var creds struct {
				Type        string `json:"type"`
				ClientEmail string `json:"client_email"`
			}
			if json.Unmarshal(data, &creds) != nil || creds.Type != "service_account" ||
				drive.NormalizeAccountEmail(creds.ClientEmail) != email {
				continue
			}
			matched = append(matched, path)
		}
	}
}

// scanServiceAccountsForDeleteDir is scanServiceAccountsForDelete
// over the real directory, read in batches so a huge directory
// is never materialized at once, with the bounded candidate
// reader (a FIFO/device/huge .json fails the scan closed
// instead of blocking the delete forever or exhausting memory).
func scanServiceAccountsForDeleteDir(dir, email string) ([]string, error) {
	f, err := os.Open(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading credentials directory: %w", err)
	}
	defer f.Close()
	var pendingErr error
	return scanServiceAccountsForDelete(dir, email, func() ([]os.DirEntry, error) {
		if pendingErr != nil {
			err := pendingErr
			pendingErr = nil
			return nil, err
		}
		entries, err := f.ReadDir(256)
		if err != nil && !errors.Is(err, io.EOF) {
			if len(entries) == 0 {
				return nil, err
			}
			pendingErr = err // surface after this batch
		}
		return entries, nil
	}, drive.ReadServiceAccountCandidate)
}

// stageMatchedServiceAccounts stages each matched file aside by
// rename to a .sa-delete-* temp name, re-reading and
// re-validating it first (the scan ran before the write lock;
// a file swapped since must not be staged on stale proof —
// import is serialized by accountGrantMu, so this is defence
// against manual filesystem changes). On any failure the
// already-staged files are restored; the bool reports whether
// anything was staged-and-restored, so the caller knows a pool
// reload is needed to undo a concurrent Load's staged-window
// snapshot (see DeleteAccount).
func stageMatchedServiceAccounts(dir, email string, matched []string,
	readFile func(string) ([]byte, error)) ([]stagedServiceAccount, bool, error) {
	var staged []stagedServiceAccount
	fail := func(err error) ([]stagedServiceAccount, bool, error) {
		restoreStagedServiceAccounts(staged)
		return nil, len(staged) > 0, err
	}
	for _, path := range matched {
		data, ferr := readFile(path)
		if ferr != nil {
			return fail(fmt.Errorf("reading credential file %s: %w", filepath.Base(path), ferr))
		}
		var creds struct {
			Type        string `json:"type"`
			ClientEmail string `json:"client_email"`
		}
		if json.Unmarshal(data, &creds) != nil || creds.Type != "service_account" ||
			drive.NormalizeAccountEmail(creds.ClientEmail) != email {
			return fail(fmt.Errorf("credential file %s changed during account removal", filepath.Base(path)))
		}
		tmp, terr := os.CreateTemp(dir, ".sa-delete-*")
		if terr != nil {
			return fail(fmt.Errorf("staging service account %s: %w", filepath.Base(path), terr))
		}
		tmpName := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		if rerr := os.Rename(path, tmpName); rerr != nil {
			return fail(fmt.Errorf("staging service account %s: %w", filepath.Base(path), rerr))
		}
		staged = append(staged, stagedServiceAccount{from: path, to: tmpName})
	}
	return staged, false, nil
}

// stageServiceAccountsForDelete scans dir for service-account
// files belonging to email and stages each aside. Kept as the
// scan+stage composition for tests; DeleteAccount uses the
// split form for lock scope (see above).
func stageServiceAccountsForDelete(dir, email string) ([]stagedServiceAccount, error) {
	staged, _, err := stageServiceAccountsForDeleteRestored(dir, email)
	return staged, err
}

func stageServiceAccountsForDeleteRestored(dir, email string) ([]stagedServiceAccount, bool, error) {
	matched, err := scanServiceAccountsForDeleteDir(dir, email)
	if err != nil {
		return nil, false, err
	}
	return stageMatchedServiceAccounts(dir, email, matched, drive.ReadServiceAccountCandidate)
}

// stageServiceAccountsForDeleteWith is stageServiceAccountsForDelete
// with the directory/file readers indirected so tests can simulate
// unreadable credentials even when running as root, where chmod
// does not actually refuse reads.
func stageServiceAccountsForDeleteWith(dir, email string,
	readDir func(string) ([]os.DirEntry, error),
	readFile func(string) ([]byte, error)) ([]stagedServiceAccount, error) {
	staged, _, err := stageServiceAccountsForDeleteWithRestored(dir, email, readDir, readFile)
	return staged, err
}

func stageServiceAccountsForDeleteWithRestored(dir, email string,
	readDir func(string) ([]os.DirEntry, error),
	readFile func(string) ([]byte, error)) ([]stagedServiceAccount, bool, error) {
	served := false
	matched, err := scanServiceAccountsForDelete(dir, email, func() ([]os.DirEntry, error) {
		if served {
			return nil, nil
		}
		served = true
		return readDir(dir)
	}, readFile)
	if err != nil {
		return nil, false, err
	}
	return stageMatchedServiceAccounts(dir, email, matched, readFile)
}

// accountNotFound signals the 404 path inside MutateTokens.
type accountNotFound struct{}

func (e *accountNotFound) Error() string { return "OAuth account not found in the storage pool." }

// revokeOAuthTokenFn is revokeOAuthToken, indirected for tests.
var revokeOAuthTokenFn = revokeOAuthToken

// revokeOAuthToken asks Google to invalidate the grant. The refresh token is
// preferred (revoking it drops the whole grant); the access token is the
// fallback. Failures are logged only: the local token is removed regardless,
// so a token Google already discarded cannot block the admin action.
func revokeOAuthToken(refreshToken, accessToken string) {
	token := refreshToken
	if token == "" {
		token = accessToken
	}
	if token == "" {
		return
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.PostForm("https://oauth2.googleapis.com/revoke", url.Values{"token": {token}})
	if err != nil {
		log.Printf("Failed to revoke the Google token: %s", logErrStatus(err))
		return
	}
	defer func() {
		drainBounded(resp.Body, 64<<10)
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		log.Printf("Google menolak revoke token (status %d); token lokal tetap dihapus.", resp.StatusCode)
	}
}
