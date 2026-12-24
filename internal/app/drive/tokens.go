package drive

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"drivestash/internal/app/config"
)

// ReadTokens parses oauth_tokens.json and decrypts every stored secret (empty
// map if missing; a corrupt or unreadable store is logged loudly, never
// silently treated as "no accounts"). Records whose ciphertext cannot be opened with the
// configured key are skipped: the account simply stays unusable until the key
// is restored, instead of failing the whole pool load. Callers that must
// distinguish "no accounts" from "store broken" use ReadTokensErr.
func (p *Pool) ReadTokens() map[string]TokenRecord {
	out, err := p.ReadTokensErr()
	if err != nil {
		logErr("Failed to read oauth_tokens.json:", err)
		return map[string]TokenRecord{}
	}
	return out
}

// ReadTokensErr is ReadTokens with the store-level error surfaced: a
// non-NotExist read failure, corrupt JSON, or an unavailable encryption
// key is an error (never an empty pool). Individually undecryptable
// records are still skipped and logged.
func (p *Pool) ReadTokensErr() (map[string]TokenRecord, error) {
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	out, _, err := p.readTokensLockedEx()
	return out, err
}

// maxTokenStoreBytes bounds oauth_tokens.json reads: a real
// store is a few KiB per account, and an unbounded ReadFile of
// a planted huge file (or a FIFO, see readTokenStoreFile) would
// wedge or OOM every pool load. 16 MiB is far beyond any real
// account count (backup archives cap at 5 MiB total).
const maxTokenStoreBytes = 16 << 20

// readTokenStoreFile reads the token store with the same hard
// bounds as ReadServiceAccountCandidate: O_NONBLOCK open (Unix)
// so a FIFO cannot block the caller forever, fstat regular-file
// check on the pinned descriptor, and a capped read. A missing
// store reports os.IsNotExist, as os.ReadFile did.
func readTokenStoreFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|saCandidateOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("checking oauth_tokens.json: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("oauth_tokens.json is not a regular file (%s)", info.Mode().Type())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTokenStoreBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading oauth_tokens.json: %w", err)
	}
	if len(data) > maxTokenStoreBytes {
		return nil, fmt.Errorf("oauth_tokens.json exceeds %d bytes", maxTokenStoreBytes)
	}
	return data, nil
}

// readTokensWithSkipped is ReadTokensErr plus the count of
// individually undecryptable records skipped and whether the
// stored form needs resealing (computed during this decrypt),
// so Load can surface a degraded pool and skip the redundant
// ensureTokensEncrypted re-read. The tokenMu wait is bounded
// by ctx: a stuck mutation (fsync stall) must not pin a
// detached reload past its budget.
func (p *Pool) readTokensWithSkipped(ctx context.Context) (map[string]TokenRecord, int, bool, int, error) {
	if err := lockMutexCtx(ctx, &p.tokenMu); err != nil {
		return nil, 0, false, 0, err
	}
	defer p.tokenMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, 0, false, 0, err
	}
	return p.readTokensLockedCapped()
}

// readTokensLockedCapped is readTokensLockedEx2 with the Load
// account cap applied BEFORE mass decryption (round 33 low): a
// store stuffed with thousands of records previously decrypted
// every record on every Load, then pooled only the first
// maxOAuthAccounts sorted accounts. Now only records belonging
// to the first maxOAuthAccounts valid normalized accounts (all
// their spelling variants, mirroring normalizedTokenAccounts)
// are decrypted; records past the cap and unusable-key records
// are dropped from the returned map without decryption (they
// stay on disk; normalizedTokenAccounts still logs unusable
// keys among the kept set — dropped unusable keys are counted
// in neither return, as they were never pooled). A plaintext
// secret field in a dropped record still flags reseal (checked
// by form, no decryption), so migration sealing is not skipped
// for records past the cap. Returns the dropped-account count
// for Load's degraded surfacing.
func (p *Pool) readTokensLockedCapped() (map[string]TokenRecord, int, bool, int, error) {
	out := map[string]TokenRecord{}
	data, err := readTokenStoreFile(p.tokensPath())
	if err != nil {
		if os.IsNotExist(err) {
			return out, 0, false, 0, nil
		}
		return nil, 0, false, 0, fmt.Errorf("reading oauth_tokens.json: %w", err)
	}
	if err := checkTokenStoreTopLevelKeys(data); err != nil {
		return nil, 0, false, 0, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, 0, false, 0, fmt.Errorf("oauth_tokens.json is corrupt: %w", err)
	}
	if out == nil {
		return nil, 0, false, 0, fmt.Errorf("oauth_tokens.json is corrupt: top level is not an object")
	}
	aead, err := p.tokenAEAD()
	if err != nil {
		return nil, 0, false, 0, fmt.Errorf("token encryption key unavailable: %w", err)
	}
	// Cap selection on normalized valid accounts, sorted — the
	// same set/order Load pools from.
	valid := map[string]bool{}
	for raw := range out {
		if email := NormalizeAccountEmail(raw); email != "" && ValidAccountEmail(email) {
			valid[email] = true
		}
	}
	dropped := 0
	keep := valid
	if len(valid) > maxOAuthAccounts {
		emails := make([]string, 0, len(valid))
		for email := range valid {
			emails = append(emails, email)
		}
		sort.Strings(emails)
		keep = make(map[string]bool, maxOAuthAccounts)
		for _, email := range emails[:maxOAuthAccounts] {
			keep[email] = true
		}
		dropped = len(emails) - maxOAuthAccounts
	}
	// Round 34 low: cap decrypted spelling variants per
	// kept account (canonical-first, mirroring
	// normalizedTokenAccounts) and retained unusable-key
	// records: thousands of variants of one email, or
	// thousands of unusable keys, previously decrypted /
	// stayed in the map (and logged) on every Load despite
	// the 512-account cap. Extras stay on disk; plaintext
	// form still flags reseal below.
	variantRank := map[string]int{}
	{
		byAccount := map[string][]string{}
		for raw := range out {
			if n := NormalizeAccountEmail(raw); keep[n] {
				byAccount[n] = append(byAccount[n], raw)
			}
		}
		for acct, raws := range byAccount {
			sort.Slice(raws, func(i, j int) bool {
				ti, tj := tokenKeyTier(acct, raws[i]), tokenKeyTier(acct, raws[j])
				if ti != tj {
					return ti < tj
				}
				return raws[i] < raws[j]
			})
			for i, raw := range raws {
				variantRank[raw] = i
			}
		}
	}
	const maxTokenVariantsPerAccount = 4
	const maxUnusableKeyRecords = 64
	unusableKept := 0
	skipped := 0
	reseal := false
	for email, rec := range out {
		normalized := NormalizeAccountEmail(email)
		if keep[normalized] && variantRank[email] >= maxTokenVariantsPerAccount {
			if (rec.Token != "" && !isEncryptedSecret(rec.Token)) ||
				(rec.RefreshToken != "" && !isEncryptedSecret(rec.RefreshToken)) ||
				(rec.ClientSecret != "" && !isEncryptedSecret(rec.ClientSecret)) {
				reseal = true
			}
			delete(out, email)
			continue
		}
		if !keep[normalized] {
			// Past the cap or unusable key: no decryption.
			// Plaintext-form secrets still need resealing.
			if (rec.Token != "" && !isEncryptedSecret(rec.Token)) ||
				(rec.RefreshToken != "" && !isEncryptedSecret(rec.RefreshToken)) ||
				(rec.ClientSecret != "" && !isEncryptedSecret(rec.ClientSecret)) {
				reseal = true
			}
			if valid[normalized] {
				delete(out, email) // past-cap account
			} else if unusableKept >= maxUnusableKeyRecords {
				// Past the retained-unusable cap: drop
				// from the returned map (stays on disk)
				// instead of logging it every Load.
				delete(out, email)
			} else {
				unusableKept++
			}
			// Unusable-key records stay in the map (still
			// encrypted) so normalizedTokenAccounts logs
			// them loudly as before; they are never pooled.
			continue
		}
		dec, need, derr := decryptRecordEx(aead, email, rec)
		if need {
			reseal = true
		}
		if derr != nil {
			skipped++
			logErr("Skipping account "+safeKeyForLog(email)+" (token cannot be decrypted):", derr)
			delete(out, email)
			continue
		}
		out[email] = dec
	}
	return out, skipped, reseal, dropped, nil
}

// readTokensLocked assumes tokenMu is held.
func (p *Pool) readTokensLocked() (map[string]TokenRecord, error) {
	out, _, err := p.readTokensLockedEx()
	return out, err
}

func (p *Pool) readTokensLockedEx() (map[string]TokenRecord, int, error) {
	out, skipped, _, err := p.readTokensLockedEx2()
	return out, skipped, err
}

// readTokensLockedEx2 additionally reports reseal-needed,
// decided during the decrypt (see decryptRecordEx).
func (p *Pool) readTokensLockedEx2() (map[string]TokenRecord, int, bool, error) {
	out := map[string]TokenRecord{}
	data, err := readTokenStoreFile(p.tokensPath())
	if err != nil {
		if os.IsNotExist(err) {
			return out, 0, false, nil
		}
		return nil, 0, false, fmt.Errorf("reading oauth_tokens.json: %w", err)
	}
	if err := checkTokenStoreTopLevelKeys(data); err != nil {
		return nil, 0, false, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, 0, false, fmt.Errorf("oauth_tokens.json is corrupt: %w", err)
	}
	if out == nil {
		return nil, 0, false, fmt.Errorf("oauth_tokens.json is corrupt: top level is not an object")
	}
	aead, err := p.tokenAEAD()
	if err != nil {
		return nil, 0, false, fmt.Errorf("token encryption key unavailable: %w", err)
	}
	skipped := 0
	reseal := false
	for email, rec := range out {
		dec, need, derr := decryptRecordEx(aead, email, rec)
		if need {
			reseal = true
		}
		if derr != nil {
			skipped++
			logErr("Skipping account "+safeKeyForLog(email)+" (token cannot be decrypted):", derr)
			delete(out, email)
			continue
		}
		out[email] = dec
	}
	return out, skipped, reseal, nil
}

// SnapshotTokensRaw returns the token store's raw bytes under tokenMu
// (backup export/import), so the snapshot cannot tear against a
// concurrent mutation. A missing store reports os.IsNotExist.
func (p *Pool) SnapshotTokensRaw() ([]byte, error) {
	unlock := p.cfg.LockTokens()
	defer unlock()
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	return readTokenStoreFile(p.tokensPath())
}

// RemoveTokensFile deletes the token store under tokenMu (backup
// rollback to a previously-absent store).
func (p *Pool) RemoveTokensFile() error {
	if p.cfg.JournalPending() {
		return config.ErrJournalPending
	}
	unlock := p.cfg.LockTokens()
	defer unlock()
	// Recheck under the lock: an import holding LockTokens can
	// latch journal-pending while this queues; the pre-lock check
	// alone let the write land after the latch and be rolled
	// back at recovery.
	if p.cfg.JournalPending() {
		return config.ErrJournalPending
	}
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	err := os.Remove(p.tokensPath())
	if os.IsNotExist(err) {
		return nil
	}
	if err == nil {
		p.tokenStoreGen.Add(1)
	}
	return err
}

// checkTokenStoreTopLevelKeys refuses duplicate top-level account
// keys in raw token-store bytes: a map decode would keep only the
// last record and a rewrite would silently drop the other account.
// Record-level duplicate/case-variant keys are refused by
// TokenRecord.UnmarshalJSON.
func checkTokenStoreTopLevelKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	first, err := dec.Token()
	if err != nil {
		return nil // syntax errors are the caller's unmarshal to report
	}
	if delim, ok := first.(json.Delim); !ok || delim != '{' {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return nil
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil
		}
		if seen[key] {
			return fmt.Errorf("oauth_tokens.json has a duplicate account key %s; remove the duplicate record and try again", logRef(key))
		}
		seen[key] = true
		// Skip the record value.
		valueToken, err := dec.Token()
		if err != nil {
			return nil
		}
		if delim, ok := valueToken.(json.Delim); ok && (delim == '{' || delim == '[') {
			depth := 1
			for depth > 0 {
				tok, err := dec.Token()
				if err != nil {
					return nil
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

// NormalizeAccountEmail is the one account-email canonicalizer:
// surrounding whitespace trimmed, then lowercased. Token-store keys,
// service-account emails, primary_download_account and every mutator
// comparison (delete, reconnect cleanup, RemoveAccount, rotation
// CAS) go through it, so a legacy/hand-edited store holding the same
// account under case/whitespace variants is one account everywhere —
// not just at pool load. EqualFold alone is not enough: it does not
// trim, so a " a@example.com " key survived deletion while Load kept
// pooling it as a@example.com.
func NormalizeAccountEmail(email string) string {
	return strings.ToLower(config.TrimIdentifier(email))
}

// accountEmailRe is the account-email shape the panel can address:
// one @, no whitespace and no U+FEFF anywhere (Go's \s does not
// cover U+FEFF, which the panel's JS trim strips only at the
// edges — an internal one can never be typed back).
var accountEmailRe = regexp.MustCompile(`^[^\s@\x{FEFF}]+@[^\s@\x{FEFF}]+$`)

// ValidAccountEmail reports whether a NORMALIZED account email
// (NormalizeAccountEmail output) is one the panel can address and
// remove: the exact validity DeleteAccount and backup token
// export/import enforce, length cap included. Pool load uses it
// to skip hand-edited token-store keys that normalize to
// something unusable ("a\uFEFF@x.com", "a b@x.com",
// "not-an-email") instead of pooling a live account the panel
// shows but can never delete (400) and backup export refuses.
//
// Control characters are rejected explicitly: the regexp's \s
// covers only [\t\n\f\r ], so ESC (ANSI escape sequences), NUL,
// DEL, the C1 controls and Unicode spaces (NBSP, em space, …)
// previously passed as "valid" — an address that can forge log
// lines / terminal escapes wherever it is printed and can never
// be typed back into the panel. Invalid UTF-8 is rejected too
// (its bytes are not addressable either).
func ValidAccountEmail(email string) bool {
	if email == "" || len(email) > 320 || !utf8.ValidString(email) {
		return false
	}
	for _, r := range email {
		// Cf format characters (zero-width joiner/space, bidi
		// controls, BOM) are log/terminal forging material too and
		// make addresses untypeable back into the panel.
		if unicode.IsControl(r) || unicode.IsSpace(r) || unicode.In(r, unicode.Cf) {
			return false
		}
	}
	return accountEmailRe.MatchString(email)
}

// tokenKeyTier ranks a raw store key against its normalized email
// for deterministic variant preference: exact canonical key first,
// then keys differing only in surrounding whitespace, then only in
// case, then any other variant (lexicographic by raw key within a
// tier). Shared by pool load and MutateTokens normalization so both
// pick the same surviving record.
func tokenKeyTier(email, raw string) int {
	switch {
	case raw == email:
		return 0
	case config.TrimIdentifier(raw) == email:
		return 1
	case strings.ToLower(raw) == email:
		return 2
	default:
		return 3
	}
}

// MutateTokens implements mutateOAuthTokens(): serialized read-modify-
// write with atomic 0600 temp-file rename. A store that cannot be read
// (other than simply absent) or parsed fails the mutation — it is never
// overwritten with just the mutated subset.
//
// The mutator sees the store as stored (every case/whitespace variant
// key, plaintext secrets), so a delete can capture and revoke every
// variant grant atomically. Before writing, the result is normalized
// centrally (see normalizeTokenStore): keys trimmed+lowercased,
// variants of one account deduped deterministically, blank keys
// dropped, unusable (non-email) keys preserved verbatim — so no
// mutator can leave a variant behind for Load to resurrect,
// whichever spelling it touched, and none silently destroys a
// credential whose key the panel cannot address.
func (p *Pool) MutateTokens(mutator func(map[string]TokenRecord) error) error {
	return p.mutateTokensEx(func(data map[string]TokenRecord, _ map[string]bool) error {
		return mutator(data)
	})
}

// mutateTokensEx is MutateTokens with the set of raw keys whose
// record could not be decrypted also handed to the mutator (rotation
// CAS must judge the same record Load pooled, which skips
// undecryptable variants). The set is a copy; mutating it has no
// effect on the write.
func (p *Pool) mutateTokensEx(mutator func(map[string]TokenRecord, map[string]bool) error) error {
	// Journal-pending gate at the token-store layer: while a
	// backup-import journal awaits recovery, the next restart
	// rolls the store back to the pre-import snapshot, so ANY
	// write here — connect, delete, and especially automatic
	// refresh-token rotation from an ordinary Drive call — would
	// be silently undone (a rotated-away refresh token restored
	// after Google killed it). Handler-level checks alone missed
	// the rotation path, which no handler mediates.
	if p.cfg.JournalPending() {
		return config.ErrJournalPending
	}
	// Shared lock with backup export/import: a connect/delete/refresh
	// mutation must never interleave with a backup snapshot/replace.
	unlock := p.cfg.LockTokens()
	defer unlock()
	// Recheck under the lock (see RemoveTokensFile): rotation
	// queued behind an import must not persist after the import
	// latches journal-pending and releases LockTokens.
	if p.cfg.JournalPending() {
		return config.ErrJournalPending
	}
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	return p.mutateTokensLockedEx(mutator)
}

// EnsureTokensEncrypted rewrites oauth_tokens.json with every secret sealed.
// It is a no-op once the store is fully encrypted, so calling it on every pool
// load migrates a legacy plaintext store on the first start after the upgrade.
func (p *Pool) EnsureTokensEncrypted() error {
	return p.ensureTokensEncrypted(context.Background())
}

// ensureTokensEncrypted is EnsureTokensEncrypted with the caller's
// context: backup import/export already hold the shared token lock
// and mark the context (config.WithTokenLockHeld) so the migration
// step of pool.Load does not deadlock against itself; every other
// caller takes the lock so plaintext sealing cannot race a backup
// replacement (and seal old tokens under an imported key).
func (p *Pool) ensureTokensEncrypted(ctx context.Context) error {
	return p.ensureTokensEncryptedMode(ctx, false, false)
}

// ensureTokensEncryptedKnown is ensureTokensEncrypted for Load,
// which already decrypted the store and knows whether reseal is
// needed: the common already-bound case skips the re-read and
// re-decrypt entirely. A store written since that read went
// through MutateTokens (always bound-sealed), so a stale
// "no reseal" cannot strand plaintext; an external hand-edit is
// caught by the next Load's own decrypt.
func (p *Pool) ensureTokensEncryptedKnown(ctx context.Context, resealNeeded bool) error {
	return p.ensureTokensEncryptedMode(ctx, true, resealNeeded)
}

func (p *Pool) ensureTokensEncryptedMode(ctx context.Context, known, resealNeeded bool) error {
	if known && !resealNeeded {
		return nil
	}
	if p.cfg.JournalPending() {
		// Resealing rewrites the store; during journal-pending
		// that write would be rolled back at recovery (and the
		// journal snapshot must stay the recovery source).
		// Migration resumes on the first Load after recovery —
		// but the skip is NOT silent success: if reseal is
		// actually needed, surface it so Load reports degraded
		// (plaintext/unbound secrets remain at rest until the
		// restart) instead of a clean load.
		if !known {
			need, err := p.tokenStoreNeedsReseal()
			if err != nil {
				return err
			}
			resealNeeded = need
		}
		if resealNeeded {
			return fmt.Errorf("%w: token reseal deferred while the backup import journal is pending; restart the server", config.ErrJournalPending)
		}
		return nil
	}
	if !config.TokenLockHeld(ctx) {
		// Try-lock only: pool.Load holds loadMu here, and a backup
		// import holds the token lock while waiting for loadMu —
		// blocking would deadlock. Skipping is safe: the migration
		// is opportunistic and the next load retries it, while the
		// backup replacement proceeds unsealed-by-us.
		unlock, ok := p.cfg.TryLockTokens()
		if !ok {
			return nil
		}
		defer unlock()
	}
	if p.cfg.JournalPending() {
		if resealNeeded {
			return fmt.Errorf("%w: token reseal deferred while the backup import journal is pending; restart the server", config.ErrJournalPending)
		}
		return nil
	}
	// Try-lock tokenMu: reseal is opportunistic and Load holds
	// loadMu here; blocking on a token-store writer (whose own
	// wait is unbounded) would stall the detached reload past
	// its budget. Skipping is safe — next Load retries.
	if !p.tokenMu.TryLock() {
		return nil
	}
	defer p.tokenMu.Unlock()
	if !known {
		data, err := readTokenStoreFile(p.tokensPath())
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if err := checkTokenStoreTopLevelKeys(data); err != nil {
			return err
		}
		tokens := map[string]TokenRecord{}
		if err := json.Unmarshal(data, &tokens); err != nil {
			// Corrupt store: report it; never overwrite it silently.
			return fmt.Errorf("parsing oauth_tokens.json: %w", err)
		}
		aead, err := p.tokenAEAD()
		if err != nil {
			return err
		}
		if !tokensNeedReseal(aead, tokens) {
			return nil
		}
	}
	// mutateTokensLocked decrypts (canonical or legacy binding),
	// normalizes keys and re-seals every field bound to the
	// canonical account identity; undecryptable records are
	// preserved untouched.
	return p.mutateTokensLocked(func(map[string]TokenRecord) error { return nil })
}

// tokenStoreNeedsReseal reads (bounded, read-only) and checks
// the stored form without taking tokenMu: used on the
// journal-pending path, where no write may happen but a needed
// reseal must still surface. The atomic-rename store makes the
// unlocked read a consistent snapshot.
func (p *Pool) tokenStoreNeedsReseal() (bool, error) {
	data, err := readTokenStoreFile(p.tokensPath())
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if err := checkTokenStoreTopLevelKeys(data); err != nil {
		return false, err
	}
	tokens := map[string]TokenRecord{}
	if err := json.Unmarshal(data, &tokens); err != nil {
		return false, fmt.Errorf("parsing oauth_tokens.json: %w", err)
	}
	if tokens == nil {
		return false, fmt.Errorf("oauth_tokens.json is corrupt: top level is not an object")
	}
	aead, err := p.tokenAEAD()
	if err != nil {
		return false, err
	}
	return tokensNeedReseal(aead, tokens), nil
}

func tokensFullyEncrypted(tokens map[string]TokenRecord) bool {
	for _, rec := range tokens {
		// A case-variant shadow in Extra (Refresh_Token etc.) is
		// never "fully encrypted": sealing must not no-op over it.
		// Unmarshal rejects such records; this covers records
		// built programmatically.
		for key := range rec.Extra {
			if !tokenRecordKnownFields[key] {
				for known := range tokenRecordKnownFields {
					if strings.EqualFold(key, known) {
						return false
					}
				}
			}
		}
		if rec.Token != "" && !isEncryptedSecret(rec.Token) {
			return false
		}
		if rec.RefreshToken != "" && !isEncryptedSecret(rec.RefreshToken) {
			return false
		}
		if rec.ClientSecret != "" && !isEncryptedSecret(rec.ClientSecret) {
			return false
		}
	}
	return true
}

// tokensNeedReseal reports whether any stored secret is not yet in
// the canonical-bound v2 form and can be migrated: legacy
// plaintext, v1, unbound v2 (every pre-AAD-binding store), or
// bound to a legacy raw-key spelling. Round 2 only resealed on an
// unrelated MutateTokens rewrite, so an idle pool kept
// transplantable unbound ciphertexts indefinitely; Load now
// migrates proactively. The check decrypts each field once
// (strict bound attempt, then legacy forms) — a handful of
// AES-GCM opens per load — and is idempotent: once bound, every
// field passes the strict attempt and no rewrite happens.
// Undecryptable values never count (see secretFieldNeedsReseal),
// so a wrong-key store is not rewritten on every load.
func tokensNeedReseal(aead cipher.AEAD, tokens map[string]TokenRecord) bool {
	if !tokensFullyEncrypted(tokens) {
		// Plaintext field or case-variant shadow: migrate/refuse
		// exactly as before.
		return true
	}
	for email, rec := range tokens {
		if secretFieldNeedsReseal(aead, email, "token", rec.Token) ||
			secretFieldNeedsReseal(aead, email, "refresh_token", rec.RefreshToken) ||
			secretFieldNeedsReseal(aead, email, "client_secret", rec.ClientSecret) {
			return true
		}
	}
	return false
}

func (p *Pool) mutateTokensLocked(mutator func(map[string]TokenRecord) error) error {
	return p.mutateTokensLockedEx(func(data map[string]TokenRecord, _ map[string]bool) error {
		return mutator(data)
	})
}

func (p *Pool) mutateTokensLockedEx(mutator func(map[string]TokenRecord, map[string]bool) error) error {
	path := p.tokensPath()
	tokens := map[string]TokenRecord{}
	data, err := readTokenStoreFile(path)
	switch {
	case err == nil:
		if err := checkTokenStoreTopLevelKeys(data); err != nil {
			return err
		}
		if err := json.Unmarshal(data, &tokens); err != nil {
			return fmt.Errorf("parsing oauth_tokens.json: %w", err)
		}
		if tokens == nil {
			return fmt.Errorf("oauth_tokens.json is corrupt: top level is not an object")
		}
	case os.IsNotExist(err):
		// First account connect creates the store.
	default:
		// Unreadable store: fail instead of treating it as empty and
		// overwriting every other account on write.
		return fmt.Errorf("reading oauth_tokens.json: %w", err)
	}
	aead, err := p.tokenAEAD()
	if err != nil {
		return err
	}
	// The mutator always sees plaintext. Records that cannot be decrypted are
	// left untouched so they are neither dropped nor double-encrypted —
	// except that any plaintext secret field in such a record is still
	// sealed before writing: a refresh token must never be persisted
	// in plaintext just because a sibling field is undecryptable.
	undecryptable := map[string]bool{}
	for email, rec := range tokens {
		dec, derr := decryptRecord(aead, email, rec)
		if derr != nil {
			logErr("Skipping account "+safeKeyForLog(email)+" (token cannot be decrypted):", derr)
			undecryptable[email] = true
			continue
		}
		tokens[email] = dec
	}
	// Snapshot for normalizeTokenStore's changed-record preference:
	// a record the mutator added or rewrote (e.g. a reconnect under
	// a variant spelling) must win over an untouched variant.
	before := make(map[string]TokenRecord, len(tokens))
	for email, rec := range tokens {
		before[email] = cloneTokenRecord(rec)
	}
	undecryptableCopy := make(map[string]bool, len(undecryptable))
	for email := range undecryptable {
		undecryptableCopy[email] = true
	}
	if err := mutator(tokens, undecryptableCopy); err != nil {
		return err
	}
	tokens, undecryptable = normalizeTokenStore(tokens, before, undecryptable)
	for email, rec := range tokens {
		if undecryptable[email] {
			sealed, serr := sealMigratableFields(aead, email, rec)
			if serr != nil {
				return fmt.Errorf("gagal mengenkripsi token %s: %w", safeKeyForLog(email), serr)
			}
			tokens[email] = sealed
			continue
		}
		enc, eerr := encryptRecord(aead, email, rec)
		if eerr != nil {
			return fmt.Errorf("gagal mengenkripsi token %s: %w", safeKeyForLog(email), eerr)
		}
		tokens[email] = enc
	}
	out, err := json.MarshalIndent(tokens, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	if err := writeFileAtomicSync(path, out); err != nil {
		return err
	}
	// Bump before tokenMu is released (callers hold it): a Load
	// that read the pre-write store sees the moved generation at
	// its swap check and retries instead of installing stale
	// clients (see Pool.Load).
	p.tokenStoreGen.Add(1)
	return nil
}

// cloneTokenRecord copies a record deeply enough for the
// before/after comparison in normalizeTokenStore (slices and the
// Extra map are copied; the raw Extra bytes are shared, as mutators
// replace entries rather than editing bytes in place).
func cloneTokenRecord(rec TokenRecord) TokenRecord {
	out := rec
	if rec.Scopes != nil {
		out.Scopes = append([]string(nil), rec.Scopes...)
	}
	if rec.Extra != nil {
		out.Extra = make(map[string]json.RawMessage, len(rec.Extra))
		for k, v := range rec.Extra {
			out.Extra[k] = v
		}
	}
	return out
}

// normalizeTokenStore canonicalizes a mutated token store before it
// is written: every key is trimmed+lowercased, keys that normalize
// to empty are dropped (Load ignores them too), and case/whitespace
// variants of one account collapse to a single record under the
// canonical key. A group whose normalized key is not a valid
// account email (ValidAccountEmail — a hand-edited key Load skips
// loudly and the panel cannot address) is preserved exactly as
// stored, every variant under its raw key: a mutation must never
// silently destroy or collapse a credential record just because
// its key is unusable. The operator fixes or removes the key in
// oauth_tokens.json by hand (backup export refuses it, naming the
// problem, until then). Preference within a variant group mirrors Load:
// decryptable records first (Load skips undecryptable ones, so the
// pooled grant is the one that must survive), then a record the
// mutator added/rewrote over untouched variants, then tokenKeyTier,
// then raw key — fully deterministic regardless of map order.
//
// Undecryptable handling is preserved: a group with no decryptable
// record keeps every variant under its raw key, untouched except
// plaintext-field sealing at write time, so a grant encrypted under
// a since-rotated key is never dropped or double-encrypted by an
// unrelated mutation. In a group with a decryptable record, a
// non-canonical undecryptable variant is likewise kept under its
// raw key (targeted mutators — delete, reconnect, RemoveAccount,
// rotation — remove every variant explicitly, so keeping it here
// cannot resurrect a removed account); only an undecryptable record
// sitting on the canonical key itself yields that slot to the
// decryptable record Load actually pools. The returned
// undecryptable set is keyed by the keys of the returned map.
func normalizeTokenStore(tokens, before map[string]TokenRecord, undecryptable map[string]bool) (map[string]TokenRecord, map[string]bool) {
	type candidate struct {
		raw           string
		rec           TokenRecord
		undecryptable bool
		changed       bool
	}
	groups := map[string][]candidate{}
	for raw, rec := range tokens {
		email := NormalizeAccountEmail(raw)
		if email == "" {
			continue
		}
		prev, existed := before[raw]
		groups[email] = append(groups[email], candidate{
			raw:           raw,
			rec:           rec,
			undecryptable: undecryptable[raw],
			changed:       !existed || !reflect.DeepEqual(prev, rec),
		})
	}
	out := make(map[string]TokenRecord, len(tokens))
	outUndecryptable := map[string]bool{}
	for email, cands := range groups {
		if !ValidAccountEmail(email) {
			// Unusable key: preserve every variant verbatim
			// under its raw key (see above) — never collapse
			// two spellings into one surviving record.
			for _, c := range cands {
				out[c.raw] = c.rec
				if c.undecryptable {
					outUndecryptable[c.raw] = true
				}
			}
			continue
		}
		sort.Slice(cands, func(i, j int) bool {
			a, b := cands[i], cands[j]
			if a.undecryptable != b.undecryptable {
				return !a.undecryptable // decryptable first
			}
			if a.changed != b.changed {
				return a.changed // mutator's record first
			}
			if ta, tb := tokenKeyTier(email, a.raw), tokenKeyTier(email, b.raw); ta != tb {
				return ta < tb
			}
			return a.raw < b.raw
		})
		if cands[0].undecryptable {
			// No decryptable record in the group: preserve every
			// variant exactly as stored.
			for _, c := range cands {
				out[c.raw] = c.rec
				outUndecryptable[c.raw] = true
			}
			continue
		}
		out[email] = cands[0].rec
		for _, c := range cands[1:] {
			if c.undecryptable && c.raw != email {
				out[c.raw] = c.rec
				outUndecryptable[c.raw] = true
			}
		}
	}
	return out, outUndecryptable
}

// sealPlaintextFields encrypts only the secret fields that are not
// already sealed (any enc:vN: version), leaving existing ciphertext untouched.
func sealPlaintextFields(aead cipher.AEAD, email string, rec TokenRecord) (TokenRecord, error) {
	// Delegates to encryptRecord on a copy with sealed fields blanked,
	// then restores them, so no field is ever double-encrypted.
	sealed := rec
	restore := map[string]string{}
	if isEncryptedSecret(rec.Token) {
		restore["token"] = rec.Token
		sealed.Token = ""
	}
	if isEncryptedSecret(rec.RefreshToken) {
		restore["refresh"] = rec.RefreshToken
		sealed.RefreshToken = ""
	}
	if isEncryptedSecret(rec.ClientSecret) {
		restore["secret"] = rec.ClientSecret
		sealed.ClientSecret = ""
	}
	enc, err := encryptRecord(aead, email, sealed)
	if err != nil {
		return rec, err
	}
	if v, ok := restore["token"]; ok {
		enc.Token = v
	}
	if v, ok := restore["refresh"]; ok {
		enc.RefreshToken = v
	}
	if v, ok := restore["secret"]; ok {
		enc.ClientSecret = v
	}
	return enc, nil
}

// sealMigratableFields reseals every field of a partially
// undecryptable record that CAN be opened (plaintext, v1, unbound
// or legacy-bound v2) into canonical-bound form, leaving the
// undecryptable sibling ciphertext untouched. sealPlaintextFields
// alone left migratable enc: fields as-is, so tokensNeedReseal
// kept counting them and ensureTokensEncrypted rewrote the store
// (atomic write + fsync + generation bump) on every Load forever
// without converging. After this, the only fields left unbound
// are the ones that cannot be opened, which tokensNeedReseal
// deliberately does not count.
func sealMigratableFields(aead cipher.AEAD, email string, rec TokenRecord) (TokenRecord, error) {
	for _, f := range []struct {
		name string
		dst  *string
	}{
		{"token", &rec.Token},
		{"refresh_token", &rec.RefreshToken},
		{"client_secret", &rec.ClientSecret},
	} {
		if *f.dst == "" || !secretFieldNeedsReseal(aead, email, f.name, *f.dst) {
			continue
		}
		plain, err := decryptSecretField(aead, email, f.name, *f.dst)
		if err != nil {
			continue // raced undecryptable: preserve verbatim
		}
		sealed, err := encryptSecretField(aead, email, f.name, plain)
		if err != nil {
			return rec, err
		}
		*f.dst = sealed
	}
	return rec, nil
}

// writeFileAtomicSync writes via a unique temp file in the same
// directory, fsyncs, renames, and fsyncs the directory. 0600 file,
// 0700 directory creation.
func writeFileAtomicSync(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// The credentials directory holds every token; tighten a
	// pre-existing loose directory.
	if info, err := os.Stat(dir); err == nil && info.Mode().Perm()&0o077 != 0 {
		_ = os.Chmod(dir, 0o700)
	}
	tmpFile, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	defer os.Remove(tmp)
	if err := tmpFile.Chmod(0o600); err != nil {
		tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (p *Pool) tokensPath() string {
	return filepath.Join(p.cfg.CredentialsDir(), "oauth_tokens.json")
}

// randHex is only used to uniquify temp file names, so a time/pid fallback
// is acceptable if the system RNG ever fails.
func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x-%d", time.Now().UnixNano(), os.Getpid())
	}
	return hex.EncodeToString(b)
}

// ReplaceTokensRaw atomically replaces the whole token store with the given
// JSON (backup import), serialized under tokenMu so it cannot race account
// connect/remove mutations. The content is validated and any plaintext
// secret field is sealed before writing, so this path can never persist
// a plaintext refresh token either; corrupt JSON — including trailing
// garbage or a second JSON value after the store object, which a
// single Decode would silently ignore while the verbatim bytes were
// installed — is rejected instead of installed.
func (p *Pool) ReplaceTokensRaw(data []byte) error {
	if p.cfg.JournalPending() {
		return config.ErrJournalPending
	}
	unlock := p.cfg.LockTokens()
	defer unlock()
	if p.cfg.JournalPending() {
		return config.ErrJournalPending
	}
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	if err := checkTokenStoreTopLevelKeys(data); err != nil {
		return err
	}
	tokens := map[string]TokenRecord{}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&tokens); err != nil {
		return fmt.Errorf("parsing replacement token store: %w", err)
	}
	// Reject anything after the store object (trailing whitespace
	// is fine): the fully-encrypted path below installs data
	// verbatim, so trailing garbage would otherwise be persisted
	// into oauth_tokens.json and corrupt every later read.
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("replacement token store has trailing data after the JSON object")
		}
		return fmt.Errorf("replacement token store has trailing data after the JSON object: %w", err)
	}
	if tokens == nil {
		return fmt.Errorf("replacement token store is not an object")
	}
	if !tokensFullyEncrypted(tokens) {
		aead, err := p.tokenAEAD()
		if err != nil {
			return err
		}
		for email, rec := range tokens {
			sealed, serr := sealPlaintextFields(aead, email, rec)
			if serr != nil {
				return fmt.Errorf("gagal mengenkripsi token %s: %w", safeKeyForLog(email), serr)
			}
			tokens[email] = sealed
		}
		out, err := json.MarshalIndent(tokens, "", "  ")
		if err != nil {
			return err
		}
		data = append(out, '\n')
	}
	if err := writeFileAtomicSync(p.tokensPath(), data); err != nil {
		return err
	}
	p.tokenStoreGen.Add(1)
	return nil
}
