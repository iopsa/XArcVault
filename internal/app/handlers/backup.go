package handlers

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
	"drivestash/internal/app/middleware"
)

// Backup export/import. The backup contains oauth_config.json,
// oauth_tokens.json and every service-account JSON exactly as stored
// (secrets encrypted at rest where the store encrypts them), including
// the keys that decrypt them — that is what makes a restore on a fresh
// install work, and also why the file must be treated as a secret.
// Contents are never logged. Routes attach RequireAuth, and both
// directions additionally require step-up proof (see login.go),
// verified inside the config+token write locks so credentials cannot
// change between proof and snapshot/replacement: export takes it from
// the X-Step-Up-Password-B64 / X-Step-Up-Totp headers, import from those
// headers or step_up_password / step_up_totp fields alongside the
// backup object. Export validates the assembled backup with the same
// validator import uses (minus the import-only rules: weak-key,
// admin_domain_only-without-APP_DOMAIN and oversized-TOTP-secret
// refusals, so a legacy install can still export for migration) and
// refuses to hand out an unrestorable file.
//
// Passphrase-encrypted backups: export with an
// X-Backup-Passphrase-B64 header (GET /api/admin/backup, same route
// and step-up proof) returns a versioned envelope
// (argon2id -> AES-256-GCM) instead of the plaintext JSON;
// import detects the envelope and takes the passphrase from the
// same header. Plaintext IMPORT is unchanged; plaintext
// EXPORT additionally requires an explicit confirmation
// header (X-Backup-Confirm-Plaintext: contains-secrets) on top
// of step-up, so an empty/absent passphrase can never silently
// produce a file holding every token and key. An
// env-only token encryption key may be exported ONLY encrypted:
// the key is then inside the envelope, never in a plaintext file.
//
// Import crash-atomicity: before mutating, import writes a
// journal with the pre-import config/token/service-account
// bytes (config.ImportJournal); a crash mid-import is rolled
// back at next startup, a verified import marks the journal
// committed and deletes it plus the .bak copies.

type backupFile struct {
	Version    int                        `json:"version"`
	ExportedAt string                     `json:"exported_at"`
	Warning    string                     `json:"warning"`
	Config     map[string]json.RawMessage `json:"config"`
	// Tokens nil on import (field missing or null) means an older
	// backup without token records: existing OAuth accounts are
	// kept (re-sealed under the restored token key when it differs)
	// and the response warns — exactly like ServiceAccounts below.
	// An explicit empty object replaces them with none.
	Tokens map[string]json.RawMessage `json:"tokens"`
	// ServiceAccounts holds credentials/*.json service-account files
	// by filename. Export always writes it (possibly empty); a nil
	// value on import means an older backup without the field, in
	// which case existing service accounts are kept and the response
	// warns about it. An explicit empty object replaces them with none.
	ServiceAccounts map[string]json.RawMessage `json:"service_accounts"`
	// Warnings lists anything the backup does not capture (e.g.
	// env-locked settings), so a restore is never silently partial.
	Warnings []string `json:"warnings,omitempty"`
	// Step-up proof for import; never part of an exported file.
	StepUpPassword string `json:"step_up_password,omitempty"`
	StepUpTOTP     string `json:"step_up_totp,omitempty"`
}

const backupWarning = "SENSITIVE: this file contains the keys that decrypt every stored secret. Store it like a password."

// ---- Passphrase-encrypted backup envelope ----
//
// Wire format (JSON, versioned):
//
//	{"format":"drivestash-backup-encrypted","version":1,
//	 "kdf":{"name":"argon2id","time":3,"memory_kib":65536,
//	        "parallelism":4,"salt":"<base64 16 bytes>"},
//	 "cipher":{"name":"aes-256-gcm","nonce":"<base64 12 bytes>"},
//	 "ciphertext":"<base64>"}
//
// The plaintext is the exact version-1 backup JSON. KDF
// parameters travel in the envelope so they can be raised later;
// import bounds them before deriving (a crafted envelope must
// not be able to demand gigabytes / minutes of argon2). The
// header fields are bound as GCM additional data, so tampering
// with format/version/kdf/cipher parameters fails decryption
// exactly like a wrong passphrase: one clean 400, no state change.
const (
	backupEnvelopeFormat = "drivestash-backup-encrypted"
	// legacyBackupEnvelopeFormat is the pre-rename (XArcVault)
	// envelope marker; imports/probes accept it, exports write
	// backupEnvelopeFormat.
	legacyBackupEnvelopeFormat = "xarcvault-backup-encrypted"
	backupEnvelopeVersion      = 1
	// minBackupPassphraseRunes is the export-side floor, counted in
	// runes after NFC normalization (bytes would let a 6-rune CJK
	// passphrase pass on byte length alone). Import
	// accepts any non-empty passphrase (it either decrypts or
	// it does not).
	minBackupPassphraseRunes = 12
	// maxBackupPassphraseRunes caps the passphrase (runes after
	// NFC; at most 4KiB of UTF-8) on BOTH export and import,
	// rejected before the weak check (whose repetition scans
	// are O(n^2)) and before any argon2 derivation. The panel
	// mirrors this cap (backupPassphraseWeak + the export
	// form's 1024-character limit in app.js) — keep them in
	// sync. No real passphrase approaches it; a longer one is
	// a paste error or a work-amplification attempt.
	maxBackupPassphraseRunes = 1024
	backupPassphraseHeader   = "X-Backup-Passphrase-B64"
	// backupPlaintextConfirmHeader/Value: the explicit opt-in a
	// plaintext (no-passphrase) export must carry. The value is
	// descriptive on purpose — sending it means the caller
	// acknowledged the file contains secrets, not just that a
	// passphrase field happened to be left empty.
	backupPlaintextConfirmHeader = "X-Backup-Confirm-Plaintext"
	backupPlaintextConfirmValue  = "contains-secrets"
	// Export KDF parameters. Import accepts a bounded range
	// (see validateHeader) for compatibility, but an envelope
	// weaker than these on either axis is warned about on
	// import: it offers less offline-guessing resistance than
	// a fresh export would.
	backupKDFTime        = 3
	backupKDFMemoryKiB   = 64 << 10
	backupKDFParallelism = 4
	// backupKDFWarningHeader is set on the import response
	// (success or later failure) when a successfully decrypted
	// envelope used weaker-than-export KDF parameters; the
	// same warning is logged and, on success, included in the
	// JSON warnings list.
	backupKDFWarningHeader = "X-Backup-Kdf-Warning"
	backupKDFWarningValue  = "weak-kdf-parameters"
)

type backupEnvelope struct {
	// ciphertext is the decoded Ciphertext, filled by
	// parseBackupEnvelopeHeader so import decodes it once
	// (header check + decrypt + passphrase-form fallbacks).
	ciphertext []byte
	Format     string `json:"format"`
	Version    int    `json:"version"`
	KDF        struct {
		Name        string `json:"name"`
		Time        uint32 `json:"time"`
		MemoryKiB   uint32 `json:"memory_kib"`
		Parallelism uint8  `json:"parallelism"`
		Salt        string `json:"salt"`
	} `json:"kdf"`
	Cipher struct {
		Name  string `json:"name"`
		Nonce string `json:"nonce"`
	} `json:"cipher"`
	Ciphertext string `json:"ciphertext"`
}

func (e *backupEnvelope) aad() []byte {
	return []byte(fmt.Sprintf("%s:v%d:%s:t=%d,m=%d,p=%d,salt=%s:%s:nonce=%s",
		e.Format, e.Version, e.KDF.Name, e.KDF.Time, e.KDF.MemoryKiB,
		e.KDF.Parallelism, e.KDF.Salt, e.Cipher.Name, e.Cipher.Nonce))
}

// validateHeader checks the envelope header (format, KDF bounds,
// salt/nonce shape) WITHOUT deriving: import runs it before step-up
// so a malformed envelope is a clean 400 that burns no TOTP code,
// while the expensive argon2 derivation itself only runs after
// step-up proof (see ImportBackup).
func (e *backupEnvelope) validateHeader() (salt, nonce []byte, err error) {
	if (e.Format != backupEnvelopeFormat && e.Format != legacyBackupEnvelopeFormat) || e.Version != backupEnvelopeVersion {
		return nil, nil, fmt.Errorf("unsupported encrypted backup format/version")
	}
	if e.KDF.Name != "argon2id" || e.Cipher.Name != "aes-256-gcm" {
		return nil, nil, fmt.Errorf("unsupported encrypted backup kdf/cipher")
	}
	// Bounds before deriving: export uses t=3, m=64MiB, p=4.
	if e.KDF.Time < 1 || e.KDF.Time > 10 ||
		e.KDF.MemoryKiB < 8<<10 || e.KDF.MemoryKiB > 256<<10 ||
		e.KDF.Parallelism < 1 || e.KDF.Parallelism > 16 {
		return nil, nil, fmt.Errorf("encrypted backup kdf parameters out of range")
	}
	salt, err = base64.StdEncoding.DecodeString(e.KDF.Salt)
	if err != nil || len(salt) < 16 || len(salt) > 64 {
		return nil, nil, fmt.Errorf("encrypted backup salt is invalid")
	}
	nonce, err = base64.StdEncoding.DecodeString(e.Cipher.Nonce)
	if err != nil || len(nonce) != 12 {
		return nil, nil, fmt.Errorf("encrypted backup nonce is invalid")
	}
	return salt, nonce, nil
}

// weakKDFParams reports whether the envelope's KDF parameters
// are weaker than a fresh export's on either cost axis.
func (e *backupEnvelope) weakKDFParams() bool {
	return e.KDF.Time < backupKDFTime || e.KDF.MemoryKiB < backupKDFMemoryKiB
}

// backupArgon2IDKey is the derivation primitive, a var so tests
// can count/block derivations without paying real argon2 cost.
var backupArgon2IDKey = argon2.IDKey

// errBackupDerivationAbandoned marks a derivation the caller
// stopped waiting for because the request context ended. The
// argon2 work itself cannot be interrupted, so it finishes in
// the background and THAT goroutine releases the semaphore slot
// (see deriveKeyContext): the caller must not release it, or a
// disconnect-and-retry loop could stack unbounded concurrent
// derivations past the cap.
var errBackupDerivationAbandoned = errors.New("backup key derivation abandoned")

func (e *backupEnvelope) deriveKey(passphrase string) ([]byte, []byte, error) {
	return e.deriveKeyContext(context.Background(), passphrase, nil)
}

// deriveKeyContext derives the envelope key, abandoning the
// wait (not the work) when ctx ends — a disconnected client
// must not pin the handler, and no further passphrase form may
// be tried after disconnect. release is the caller's argon2
// semaphore release: on normal completion the caller still owns
// it; on abandonment ownership transfers to the background
// goroutine, which releases only once the derivation actually
// finishes, so the concurrency cap holds even for abandoned
// work. A ctx already ended before the derivation starts
// returns ctx.Err() unwrapped and ownership stays with the
// caller (nothing was started).
func (e *backupEnvelope) deriveKeyContext(ctx context.Context, passphrase string, release func()) ([]byte, []byte, error) {
	salt, nonce, err := e.validateHeader()
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	type result struct{ key []byte }
	done := make(chan result, 1)
	go func() {
		done <- result{backupArgon2IDKey([]byte(passphrase), salt,
			e.KDF.Time, e.KDF.MemoryKiB, e.KDF.Parallelism, 32)}
	}()
	select {
	case res := <-done:
		return res.key, nonce, nil
	case <-ctx.Done():
		go func() {
			<-done
			if release != nil {
				release()
			}
		}()
		return nil, nil, fmt.Errorf("%w: %w", errBackupDerivationAbandoned, ctx.Err())
	}
}

// parseBackupEnvelopeHeader decodes an envelope and validates its
// header only — no key derivation. Any defect is
// errBackupDecryption, like decrypt failures.
func parseBackupEnvelopeHeader(data []byte) (*backupEnvelope, error) {
	var env backupEnvelope
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, errBackupDecryption
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errBackupDecryption
	}
	if _, _, err := env.validateHeader(); err != nil {
		return nil, errBackupDecryption
	}
	// Ciphertext shape is checked here too, before step-up: a
	// missing/non-base64/truncated ciphertext (shorter than the
	// GCM tag) can never decrypt, and must not burn a TOTP code
	// plus an argon2 derivation to discover that.
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil || len(ciphertext) <= 16 {
		return nil, errBackupDecryption
	}
	env.ciphertext = ciphertext
	// Drop the base64 form: holding both copies of a
	// multi-MiB ciphertext for the whole import is waste.
	env.Ciphertext = ""
	return &env, nil
}

// backupArgon2Sem caps concurrent argon2 derivations (export
// encryption + import decryption) process-wide: each derivation
// allocates up to 256 MiB (envelope bound) and burns seconds of
// CPU, so unbounded concurrency is a memory/CPU exhaustion vector
// even behind auth. Two slots keep a legitimate export+import
// overlap working; excess callers wait briefly, then get 503.
// A per-session cap of one derivation additionally stops a single
// (possibly stolen) session from occupying both slots.
var backupArgon2Sem = make(chan struct{}, 2)

var backupArgon2Sessions = struct {
	sync.Mutex
	held map[string]bool
}{held: map[string]bool{}}

// backupArgon2Wait bounds how long a caller queues for a slot;
// a var so tests can shorten it.
var backupArgon2Wait = 5 * time.Second

// backupSessionCandidates extracts the presented session tokens
// exactly as middleware.RequireAuth (sessionCandidates there)
// and adminSessionToken (oauth.go) do: Bearer first
// (case-insensitive scheme, spaces/tabs after it), then the
// session cookie, each tried in turn — an empty or invalid
// Bearer token does not shadow a valid cookie session. Backup
// must judge the same session RequireAuth authenticated: the
// old single-token extraction (exact "Bearer " prefix, Bearer
// wins outright) keyed the argon2 per-session cap differently
// from the authenticated session for lowercase/tab spellings
// and refused the session recheck for an invalid-Bearer +
// valid-cookie request RequireAuth had accepted.
func backupSessionCandidates(r *http.Request) []string {
	var out []string
	if h := r.Header.Get("Authorization"); h != "" {
		if i := strings.IndexAny(h, " \t"); i > 0 &&
			strings.EqualFold(h[:i], "Bearer") {
			if token := strings.TrimSpace(h[i+1:]); token != "" {
				out = append(out, token)
			}
		}
	}
	if v, ok := middleware.SessionCookieValue(r); ok && v != "" {
		if len(out) == 0 || out[0] != v {
			out = append(out, v)
		}
	}
	return out
}

// backupPresentedSessionToken is the first presented candidate,
// for presence checks only; verification tries every candidate
// (backupAdminSessionClaims).
func backupPresentedSessionToken(r *http.Request) string {
	if candidates := backupSessionCandidates(r); len(candidates) > 0 {
		return candidates[0]
	}
	return ""
}

// backupAdminSessionClaims verifies a presented candidate (per
// backupSessionCandidates, in RequireAuth's order) as a full,
// unrevoked admin session at call time.
func backupAdminSessionClaims(cfg *config.Config, r *http.Request) (*crypto.Claims, bool) {
	if cfg == nil {
		return nil, false
	}
	for _, token := range backupSessionCandidates(r) {
		claims, err := crypto.Verify(cfg.SecretKey(), token)
		if err == nil && claims.Scope == "" && claims.Sub == "admin" &&
			claims.SessionVersion == cfg.SessionVersion() && !cfg.IsTokenRevoked(claims.JTI) {
			return claims, true
		}
	}
	return nil, false
}

// requireBackupSessionStillValid is the backup-local session
// recheck (middleware-matching candidate extraction): a presented
// session that no longer verifies — revoked, expired, session
// version bumped — is refused, as is the must-change gate. A
// request presenting no token at all never passed RequireAuth
// (direct handler tests); the step-up proof remains its gate,
// matching requireSessionStillValid's convention.
func requireBackupSessionStillValid(cfg *config.Config, w http.ResponseWriter, r *http.Request) bool {
	if backupPresentedSessionToken(r) != "" {
		if _, ok := backupAdminSessionClaims(cfg, r); !ok {
			writeErr(w, http.StatusUnauthorized, "Session revoked. Sign in again.")
			return false
		}
	}
	if mustChangeEffective(cfg) {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"detail":               "The default password must be changed before using the panel. Change it in Settings.",
			"code":                 "must_change_password",
			"must_change_password": true,
		})
		return false
	}
	return true
}

// backupArgon2SessionKey identifies the caller's VERIFIED
// session for the per-session cap: the jti of the admin token
// that actually authenticates (extracted exactly as
// RequireAuth reads it, empty-Bearer cookie fallback included),
// hashed so the token itself is never retained. Keying on raw
// presented headers/cookies let one stolen session occupy both
// global slots by varying dummy session cookies or switching
// Bearer-vs-cookie presentation; the verified jti is the same
// however the token is presented. Unverifiable/absent
// credentials fall back to the client IP (those requests fail
// auth/step-up before deriving anyway).
func backupArgon2SessionKey(cfg *config.Config, r *http.Request) string {
	if claims, ok := backupAdminSessionClaims(cfg, r); ok && claims.JTI != "" {
		sum := sha256.Sum256([]byte(claims.Sub + "\x00" + claims.JTI))
		return "jti:" + hex.EncodeToString(sum[:])
	}
	return "ip:" + middleware.ClientIP(r)
}

// acquireBackupArgon2 claims a derivation slot, waiting up to
// backupArgon2Wait (or request cancellation). ok=false means the
// caller answers 503 backup_busy without deriving. The release
// function is idempotent: a second call is a no-op, never a
// stolen slot or a deadlock.
func acquireBackupArgon2(cfg *config.Config, r *http.Request, memoryKiB uint32) (release func(), ok bool) {
	return acquireBackupArgon2Wait(cfg, r, memoryKiB, backupArgon2Wait)
}

// acquireBackupArgon2KDF is acquireBackupArgon2 with the
// envelope's full KDF parameters: slot weight counts total
// work (time*memory) as well as memory alone, so a t=10
// envelope at 64 MiB — over 3x the work of a fresh export,
// whatever its parallelism — claims both slots instead of
// one.
func acquireBackupArgon2KDF(cfg *config.Config, r *http.Request, kdfTime, memoryKiB uint32, parallelism uint8) (release func(), ok bool) {
	return acquireBackupArgon2WaitWeight(cfg, r, argon2SlotWeight(kdfTime, memoryKiB, parallelism), backupArgon2Wait)
}

// argon2SlotWeight: 2 slots when memory exceeds the export
// 64 MiB OR total work (time*memoryKiB, the quantity argon2
// actually spends; parallelism only spreads it across cores)
// exceeds a fresh export's (3*64 MiB); else 1. The old
// time*parallelism metric let t=10/p=1/m=64MiB (3.3x export
// work) claim one slot while t=1/p=16/m=8MiB (a fraction of
// it) claimed both.
func argon2SlotWeight(kdfTime, memoryKiB uint32, parallelism uint8) int {
	// Parallelism counts too (round 9): t=3/m=64MiB/p=16 runs
	// 16 lanes — two such derivations are 32 lanes on a 2-vCPU
	// host — even though t*memory equals a fresh export. A
	// small-memory envelope (t=1/m=8MiB/p=16) stays weight 1:
	// its lanes finish before they can starve the host.
	if memoryKiB > 64<<10 ||
		uint64(kdfTime)*uint64(memoryKiB) > uint64(backupKDFTime)*uint64(backupKDFMemoryKiB) ||
		(parallelism >= 8 && memoryKiB >= 32<<10) {
		return 2
	}
	return 1
}

// backupArgon2HeavyWaiters counts weight-2 acquirers waiting
// for their second slot (round 9 fairness): weight-1 callers
// yield while one waits, instead of repeatedly stealing the
// last slot and starving the heavy derivation into timeout.
var backupArgon2HeavyWaiters = struct {
	sync.Mutex
	n int
}{}

// acquireBackupArgon2Wait claims derivation slots. A derivation
// over 64 MiB (import envelopes may demand up to 256 MiB)
// claims BOTH global slots, so two max-memory derivations can
// never run concurrently (512 MiB on a 1.9 GiB host); the
// export derivation (64 MiB) claims one.
func acquireBackupArgon2Wait(cfg *config.Config, r *http.Request, memoryKiB uint32, wait time.Duration) (release func(), ok bool) {
	return acquireBackupArgon2WaitWeight(cfg, r, argon2SlotWeight(backupKDFTime, memoryKiB, backupKDFParallelism), wait)
}

func acquireBackupArgon2WaitWeight(cfg *config.Config, r *http.Request, slots int, wait time.Duration) (release func(), ok bool) {
	if slots < 1 {
		slots = 1
	}
	if slots > 2 {
		slots = 2
	}
	key := backupArgon2SessionKey(cfg, r)
	backupArgon2Sessions.Lock()
	if backupArgon2Sessions.held[key] {
		backupArgon2Sessions.Unlock()
		return nil, false
	}
	backupArgon2Sessions.held[key] = true
	backupArgon2Sessions.Unlock()
	releaseSession := func() {
		backupArgon2Sessions.Lock()
		delete(backupArgon2Sessions.held, key)
		backupArgon2Sessions.Unlock()
	}
	held := 0
	releaseHeld := func() {
		for ; held > 0; held-- {
			<-backupArgon2Sem
		}
		releaseSession()
	}
	claim := func() (func(), bool) {
		var once sync.Once
		n := held
		return func() {
			once.Do(func() {
				for i := 0; i < n; i++ {
					<-backupArgon2Sem
				}
				releaseSession()
			})
		}, true
	}
	if slots == 2 {
		backupArgon2HeavyWaiters.Lock()
		backupArgon2HeavyWaiters.n++
		backupArgon2HeavyWaiters.Unlock()
		defer func() {
			backupArgon2HeavyWaiters.Lock()
			backupArgon2HeavyWaiters.n--
			backupArgon2HeavyWaiters.Unlock()
		}()
	}
	deadline := time.Now().Add(wait)
	for held < slots {
		if slots == 1 {
			backupArgon2HeavyWaiters.Lock()
			heavyWaiting := backupArgon2HeavyWaiters.n > 0
			backupArgon2HeavyWaiters.Unlock()
			if heavyWaiting && len(backupArgon2Sem) >= 1 {
				// Yield the last slot to the heavy waiter;
				// poll briefly within our own deadline.
				if time.Until(deadline) <= 0 && wait > 0 {
					releaseHeld()
					return nil, false
				}
				select {
				case <-time.After(5 * time.Millisecond):
					continue
				case <-r.Context().Done():
					releaseHeld()
					return nil, false
				}
			}
		}
		remaining := time.Until(deadline)
		if wait <= 0 {
			remaining = 0
		}
		if remaining <= 0 {
			select {
			case backupArgon2Sem <- struct{}{}:
				held++
				continue
			default:
				releaseHeld()
				return nil, false
			}
		}
		timer := time.NewTimer(remaining)
		select {
		case backupArgon2Sem <- struct{}{}:
			timer.Stop()
			held++
		case <-timer.C:
			releaseHeld()
			return nil, false
		case <-r.Context().Done():
			timer.Stop()
			releaseHeld()
			return nil, false
		}
	}
	return claim()
}

func writeBackupBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", retryAfterHeader(5))
	writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
		"detail": "Another backup encryption/decryption is in progress. Wait a few seconds and try again. Nothing was changed.",
		"code":   "backup_busy",
	})
}

// normalizeBackupPassphrase NFC-normalizes a passphrase so the
// same typed passphrase derives the same key regardless of the
// keyboard/OS composition form (composed vs decomposed accents).
// Export and import both pass through here (via the header
// reader); import additionally tries the NFD form for envelopes
// created before normalization existed (see
// decryptParsedBackupEnvelopeContext for the exact fallback
// cap and its mixed-composition limitation).
func normalizeBackupPassphrase(passphrase string) string {
	return norm.NFC.String(passphrase)
}

// backupPassphraseTooLong reports whether the (NFC-normalized)
// passphrase exceeds maxBackupPassphraseRunes. Checked before
// the weak check and before any argon2 derivation, on export
// and import alike.
func backupPassphraseTooLong(passphrase string) bool {
	return utf8.RuneCountInString(passphrase) > maxBackupPassphraseRunes
}

// commonPassphraseWords is the dictionary the common-pattern
// check matches (exact, reversed, inserted, edit-1). Frontend
// mirror: copy this list exactly, in order.
var commonPassphraseWords = []string{
	"password", "passwd", "qwerty", "letmein", "welcome",
	"admin", "changeme", "drivestash", "xarcvault", "xarchive",
	"123456", "654321", "123456789", "987654321", "abc123",
	"iloveyou", "monkey", "dragon", "football", "sunshine",
	"master", "shadow", "hello", "jakarta", "bismillah",
	"indonesia", "superman", "batman", "princess", "qwertyuiop",
	"asdfghjkl", "zxcvbnm", "abcdef", "fedcba",
	// Months and weekdays (January2025! and friends).
	"january", "february", "march", "april", "august", "september", "october", "november",
	"december", "januari", "februari", "maret", "agustus", "oktober", "desember",
	"monday", "tuesday", "wednesday", "thursday", "friday",
	"saturday", "sunday", "senin", "selasa", "kamis",
	"jumat", "sabtu", "minggu",
	// Common names.
	"michael", "jordan", "james", "robert", "david",
	"william", "richard", "joseph", "thomas", "charles",
	"daniel", "matthew", "anthony", "donald", "steven",
	"andrew", "joshua", "kevin", "brian", "george", "edward",
	"ronald", "timothy", "jason", "jeffrey", "jacob",
	"nicholas", "jonathan", "stephen", "larry",
	"justin", "scott", "frank", "brandon", "benjamin",
	"samuel", "gregory", "alexander", "patrick", "dennis", "jerry", "tyler", "aaron", "nathan",
	"henry", "douglas", "zachary", "ethan", "jeremy", "harold", "keith", "christian",
	"roger", "terry", "austin", "gerald", "jordan", "bryan", "billy", "bruce", "albert", "willie",
	"wayne", "elijah", "randy", "patricia", "jennifer", "linda", "elizabeth", "barbara",
	"susan", "jessica", "sarah", "karen", "nancy", "betty", "margaret", "sandra", "ashley", "kimberly",
	"emily", "michelle", "amanda", "melissa", "deborah",
	"stephanie", "rebecca", "sharon", "laura", "cynthia",
	"kathleen", "angela", "shirley", "brenda",
	"pamela", "nicole", "helen", "samantha",
	"katherine", "christine", "debra", "rachel", "carolyn",
	"janet", "maria", "olivia", "heather", "diane", "julie",
	"joyce", "victoria", "kelly", "christina", "lauren",
	"evelyn", "judith", "andrea", "hannah", "megan",
	"cheryl", "jacqueline", "martha", "madison", "teresa",
	"gloria", "janice", "grace", "julia", "theresa", "beverly", "denise", "marilyn",
	"amber", "danielle", "abigail", "brittany", "diana",
	"natalie", "sophia", "alexis", "kayla",
	// Indonesian names / cities / words.
	"bambang", "slamet", "sutrisno",
	"supardi", "suparman", "suryadi", "wahyudi", "hidayat",
	"nugroho", "pratama", "saputra", "saputri", "lestari",
	"rahmawati", "fitriani", "anggraini", "puspita", "yanti", "surabaya", "bandung", "medan", "semarang", "makassar",
	"palembang", "tangerang", "depok", "bekasi", "bogor",
	"yogyakarta", "jogja", "malang", "batam",
	"pekanbaru", "denpasar", "lombok", "garuda",
	"merdeka", "pancasila", "nusantara", "archipelago",
	"sayang", "cinta", "kasih", "selamat", "bahagia",
	"sejahtera", "makmur", "sentosa", "abadi", // Brands / platforms / dictionary staples.
	"facebook", "google", "youtube", "instagram", "twitter",
	"tiktok", "whatsapp", "telegram", "netflix", "amazon",
	"apple", "microsoft", "samsung", "tokopedia", "shopee",
	"gojek", "computer", "internet", "freedom",
	"liberty", "victory", "champion", "warrior", "hunter",
	"killer", "golden", "silver", "diamond", "crystal",
	"thunder", "lightning", "storm", "ocean", "river",
	"mountain", "forest", "garden", "flower", "rainbow",
	"sunset", "sunrise", "winter", "summer", "autumn",
	"spring", "season", "holiday", "birthday", "family",
	"friend", "forever", "always", "never", "secret",
	"private", "public", "access", "system", "server",
	"network", "security",
	// Pangram / aggregate-coverage staples (round 8): a
	// passphrase built by concatenating dictionary words is
	// judged on aggregate coverage, which needs the words
	// it is built from to be listed.
	"quick", "brown", "jumps", "lazy", "elephant",
}

// commonPassphraseWordsReversed is commonPassphraseWords with
// each entry reversed, precomputed once: the weak check runs
// per export attempt and must not re-reverse 300+ words (or
// re-convert the normalized form) on every call.
var commonPassphraseWordsReversed = func() []string {
	out := make([]string, len(commonPassphraseWords))
	for i, w := range commonPassphraseWords {
		r := []rune(w)
		for a, b := 0, len(r)-1; a < b; a, b = a+1, b-1 {
			r[a], r[b] = r[b], r[a]
		}
		out[i] = string(r)
	}
	return out
}()

// backupPassphraseWeak reports whether an export passphrase meets
// the length floor but is trivially guessable. The envelope is
// only as strong as this passphrase against offline guessing, so
// length alone is not enough. All metrics are rune-based after
// NFC normalization (byte metrics let a handful of multibyte
// runes pass on length/entropy they do not have). Weak means
// any of:
//
//   - a common-password pattern after leet/separator
//     normalization ("P@ssw0rd", "pass-word", "Ch@ng3Me" all
//     fold to the common word), including reversed spellings,
//     up to two inserted characters (either direction), and —
//     for alphabetic words of 6+ letters — one substitution or
//     deletion (either direction), at ANY length — waived only
//     for a genuinely long passphrase (>= 28 runes) where the
//     common word is a small part of a non-repeating whole, and
//     never waived in aggregate: a passphrase CONSTRUCTED from
//     dictionary words (exact or mutated), sequence words
//     (including month/weekday abbreviations and Indonesian
//     colors) or word+year shapes, their union covering most
//     of it, is weak however long;
//   - exact repetition of a shorter unit ("Password123!" twice,
//     "abcabcabcabc"), near-repetition with a few characters
//     changed, or a core followed by its own reverse
//     ("Xk9!mQ2#zP7&" + "&7Pz#2Qm!9kX");
//   - too few distinct runes, or under ~40 bits of per-rune
//     Shannon entropy (36 for a 12-rune four-class passphrase,
//     whose sample entropy ceiling is ~43 bits even when every
//     rune is distinct, so 40 false-rejects ordinary random
//     12-rune passwords with a repeated pair or two);
//   - too few character classes for its effective length
//     (<16: 3+ classes; 16-23: 2+; >=24: 2+ or 4+ words),
//     where combining marks and other padding runes count
//     toward neither length, distinct, entropy nor classes;
//   - an all-words phrase with too few/short tokens however
//     separated ("correct.horse.battery",
//     "correct1horse1battery", "cat dog bird fish frog",
//     titlecase "Correct Giraffe Penguin");
//   - a sequence run (constant codepoint step of magnitude
//     1-4, either direction: "abcd", "acegikmo", "aeimquy"),
//     a caseless-script sequence (Chinese numerals, Hangul
//     order, gojuon), a keyboard row/column run, or a longer
//     keyboard walk (adjacent keys on the main or numpad
//     layout, including column-to-column jumps:
//     "1qaz2wsx3edc...", numpad "147258369", "789456123")
//     whose length is large for the passphrase length;
//   - invisible padding (format characters, variation
//     selectors including U+E0100-U+E01EF, Hangul fillers,
//     soft hyphens, leading/trailing whitespace) inflating the
//     length without adding guesswork, and padding-class
//     density (private-use / unassigned / control runes,
//     stacked combining marks, joiners between Latin letters
//     at high density). ZWNJ/ZWJ between letters
//     (Persian/Arabic/Indic orthography) and ZWJ/VS16 in
//     emoji sequences are legitimate text, not padding, and
//     legitimate combining marks (pointed Hebrew/Arabic,
//     Thai, Indic) are judged on their base letters.
//
// Frontend mirror spec (the panel's backupPassphraseWeak must
// apply exactly these checks in exactly this order; n is the
// rune count after NFC, "folded" is the lowercased passphrase,
// "normalized" is defined in step 4, "effective length" /
// counted is defined in step 7):
//
//  1. NFC-normalize. Weak if n == 0, n > 1024
//     (maxBackupPassphraseRunes, before the O(n^2) scans in
//     step 3), or trimming whitespace changes the string.
//  2. Invisible padding + padding density. Weak if any rune
//     is in category Cf, in U+FE00-U+FE0E, in
//     U+E0100-U+E01EF, in U+180B-U+180F, or is U+00AD,
//     U+034F, U+17B4, U+17B5, U+2028, U+2029, U+115F,
//     U+1160, U+2800, U+3164, U+FFA0 or U+FFFC; any control
//     (Cc), unassigned (Cn) or noncharacter (U+FDD0-U+FDEF,
//     or low 16 bits FFFE/FFFF) rune; any whitespace other
//     than a single interior U+0020 (no tabs/newlines/NBSP,
//     no 2+ consecutive spaces); or a run of 3+ consecutive
//     marks (M*). Exceptions: U+200C/U+200D allowed iff prev
//     is L*/M* and next is L*, OR prev and next are both
//     emoji bases (category So, U+2600-U+27BF, or
//     U+1F000-U+1FAFF); U+FE0F (VS16) allowed iff prev is an
//     emoji base. Density: private-use (Co) runes > 2 is
//     weak; joiners (U+200C/U+200D not emoji-flanked) with
//     3*joiners > letter count is weak. Marks, joiners, VS16
//     and Co runes are padding-excluded: they mint no class
//     (step 7) and are excluded from distinct/entropy and
//     the effective length (steps 7-9).
//  3. Repetition on folded: weak if folded is an exact repeat
//     of a shorter unit (any unit with 2*unit <= n dividing n),
//     or a near-repeat: some unit >= 4 with 2*unit <= n where
//     folded[i] != folded[i mod unit] for at most
//     max(1, floor(n/10)) positions i >= unit.
//  4. Normalized form: NFKC, lowercase, map every rune through
//     homoglyphFold (copy that table exactly, small-capital
//     entries included), then leet-fold @/4->a, 0->o, 1/!/|->i,
//     3->e, 5/$->s, 7->t, 8->b, keeping only letters and digits
//     (category Nd) and dropping everything else.
//  5. Common patterns: for each word in commonPassphraseWords
//     (copy it exactly, duplicate "jordan" included), weak if
//     normalized contains the word, its reverse, either as a
//     subsequence with at most 2 extra runes inserted inside
//     the span, or — only for all-letter words of length
//     >= 6 — a same-length window differing from the word or
//     its reverse in exactly 1 position (substitution), or
//     the word/reverse with one letter deleted as a substring
//     (deletion). Waiver per word: not weak for that word if
//     n >= 28 AND len(word) <= 30% of the normalized rune
//     count AND at least 20 normalized runes lie outside the
//     word (normalized count minus len(word) >= 20),
//     whichever variant matched.
//     Aggregate (no waiver): collect every exact/reverse
//     occurrence interval, plus every mutated (insertion /
//     substitution / deletion, either direction) interval
//     that is adjacency-supported — another listed word's
//     interval (exact or mutated, different word string)
//     starts within 2 runes after it ends or ends within 2
//     runes before it starts. Distinct counting is
//     deduplicated by word string (the duplicate "jordan"
//     entry counts once). Word sequences (wordSequences,
//     copy exactly, abbreviations and Indonesian colors
//     included; forward AND reverse order): a run is 3+
//     consecutive sequence words in normalized with a gap of
//     0 runes, 1 rune (any), or 2-3 identical runes between
//     consecutive words, span including gaps; pick
//     non-overlapping runs longest-first (most words, then
//     longest span, then earliest start). Weak if any run
//     exists and n < 28; or the sequence union covers
//     >= 50% of normalized; or 2+ picked runs cover >= 40%;
//     or the combined dictionary+sequence union covers
//     >= 60%, or >= 50% with distinctCovered + picked runs
//     >= 2, or >= 40% with distinctCovered + picked runs
//     >= 3.
//     5b. Word+year shape (original runes, any n; digits are
//     Nd or No, any script; a core is a letter chunk with
//     marks attached, optionally split by 1-2 separators into
//     two chunks, letters counted without marks; a digit run
//     is digits with marks attached, optionally split by
//     1-2 separators into up to three chunks; a separator
//     is one rune that is neither letter, digit nor mark):
//     optional prefix of up to 6 separators, then either
//     [core 2+ letters, up to 3 separators, 2-8 digits, tail
//     <= 3 runes (<= 8 if core <= 5 letters and digits >= 4)]
//     or [2-8 digits, up to 3 separators, core 2+ letters,
//     tail <= 4 (<= 8 if core <= 5 and digits >= 4)] is weak.
//     Aggregate: occurrences of [core, up to 3 separators,
//     2-8 digits] scanned left to right non-overlapping (a
//     2-letter core needs 4+ digits) whose spans cover
//     >= 50% of n with 2+ occurrences, or >= 40% with 3+,
//     is weak.
//     5c. Caseless-script sequences (loSequences, copy
//     exactly; forward AND reverse): a run is 4+ consecutive
//     list items in the original runes with 0-3 non-letter
//     runes between items; pick non-overlapping runs
//     longest-first as in step 5. Weak if the longest run
//     >= L (L = 4 if effective length < 20, 6 if < 32, else
//     8), or the picked runs' effective-rune union covers
//     >= 50% of the effective length, or 2+ picked runs
//     cover >= 40%.
//     5d. All-words phrases: tokens are letter chunks (marks
//     attached, not counted as letters); leading/trailing
//     separator runs of up to 6 non-letter runes are allowed,
//     and each internal separator run must be 1 non-letter
//     rune, or 2-4 runes that are all space/punctuation, all
//     digits (Nd/No), or one repeated rune — otherwise not
//     all-words. With 2-3 tokens: total letters < 23 is weak
//     unless every token has 6+ letters and looks random.
//     With 4+ tokens: total letters < 20 is weak unless
//     every token has 3+ letters and looks random. A token
//     looks random iff it has lowercase plus an uppercase
//     letter after the first letter (titlecase does not
//     count), or vowel ratio <= 20% (vowels aeiouAEIOU).
//  6. Core+reverse: weak if normalized, after trimming a
//     total of at most 4 runes from its two ends combined, is
//     a palindrome of length >= 12 (a core of 6+ runes followed
//     by its reverse, optionally with one middle rune).
//  7. Classes (lower/upper/digit/caseless-Lo/other by Unicode
//     category of the NFC runes; digit is Nd or No; marks and
//     Co mint no class; Lo is its own class only when Lo
//     runes >= 2 AND >= 10% of letters) and word count.
//     Effective length (counted) is n excluding marks,
//     joiners, VS16 and Co runes. Weak if (counted < 16 and
//     classes < 3) or (counted < 24 and classes < 2) or
//     (counted >= 24 and classes < 2 and words < 4) — all
//     waived for Lo-dominant text (Lo >= 60% of letters,
//     counted >= 12, distinct >= 10), the last two also
//     waived when counted >= 24 and distinct runes >= 12
//     (longVaried). Distinct here is step 9's count.
//  8. Sequences/walks on folded, limit L = 4 if counted < 20,
//     6 if 20 <= counted < 32, 8 if counted >= 32: weak if
//     the longest constant-step run (step magnitude 1-4,
//     either direction) >= L, or the longest straight run
//     along any row/column string in longestKeyboardRun
//     (either direction) >= L, or the longest keyboard walk
//     (longestKeyboardWalk: adjacent-key steps on the
//     main/numpad layouts after shift-folding, plus the
//     column/row jump transitions listed there, same key
//     twice breaks the walk) >= 6 if counted < 20 else >= 8.
//     The walk limit deliberately does NOT scale like L: a
//     keyboard column is at most 4 keys, so scaling L to 6/8
//     made long column/numpad patterns ("1qaz2wsx..." at
//     counted >= 20) invisible to the straight-run check.
//  9. Distinct runes (NFC, case-sensitive, excluding marks,
//     joiners, VS16 and Co) < 6 is weak; total per-rune
//     Shannon entropy over those same counted runes
//     (-sum(c*log2(c/counted))) < 40 is weak, except the
//     floor is 36 when counted == 12 and classes == 4.
//
// Import never weak-checks.
func backupPassphraseWeak(passphrase string) bool {
	passphrase = normalizeBackupPassphrase(passphrase)
	runes := []rune(passphrase)
	n := len(runes)
	if n == 0 || n > maxBackupPassphraseRunes {
		// Length cap before the O(n^2) repetition scans
		// below (frontend mirror: same check, same place).
		return true
	}
	// Invisible padding: format characters (zero-width, bidi
	// controls, BOM), variation selectors (both the U+FE00
	// block and the U+E0100 supplement), Hangul fillers
	// (U+115F/U+1160/U+3164/U+FFA0 render blank), soft hyphens
	// and line/paragraph separators add runes an attacker does
	// not have to guess; leading/trailing whitespace is padding
	// the same way. Interior spaces (passphrases) are fine.
	// The one exception is ZWNJ/ZWJ in legitimate orthographic
	// position — between letters (a mark may precede, as in
	// Indic consonant+virama+ZWJ+consonant): Persian/Arabic/
	// Indic passphrases use them as real text. At an end or
	// next to digits/symbols/spaces they are padding again.
	if strings.TrimSpace(passphrase) != passphrase {
		return true
	}
	// Padding density (round 8): private-use runes and
	// joiners between letters are legitimate in small
	// numbers (a PUA glyph, Persian orthography) but inflate
	// length/distinct/entropy when stacked; emoji ZWJ/VS16
	// sequences are legitimate text. Stacked combining marks
	// (3+ in a row) likewise inflate without guesswork.
	letters, joiners, privateUse, markRun := 0, 0, 0, 0
	for i, r := range runes {
		if unicode.IsLetter(r) {
			letters++
		}
		if unicode.IsMark(r) {
			markRun++
			if markRun >= 3 {
				return true
			}
		} else {
			markRun = 0
		}
		switch {
		case r == 0x200C || r == 0x200D:
			if i == 0 || i == n-1 {
				return true
			}
			prev, next := runes[i-1], runes[i+1]
			if isEmojiBase(prev) && isEmojiBase(next) {
				continue // emoji ZWJ sequence, not padding
			}
			if (unicode.IsLetter(prev) || unicode.IsMark(prev)) &&
				unicode.IsLetter(next) {
				joiners++
				continue
			}
			return true
		case r == 0xFE0F: // VS16: emoji presentation selector
			if i > 0 && isEmojiBase(runes[i-1]) {
				continue
			}
			return true
		case unicode.In(r, unicode.Co):
			privateUse++
			if privateUse > 2 {
				return true
			}
		case unicode.IsSpace(r):
			// Only single interior ASCII spaces: tabs,
			// newlines, NBSP and doubled spaces are
			// invisible length.
			if r != ' ' || (i > 0 && runes[i-1] == ' ') {
				return true
			}
		case unicode.In(r, unicode.Cf) || unicode.In(r, unicode.Cc) ||
			unicode.In(r, unicode.Cn) ||
			(r >= 0xFE00 && r <= 0xFE0E) ||
			(r >= 0xE0100 && r <= 0xE01EF) ||
			(r >= 0x180B && r <= 0x180F) ||
			(r >= 0xFDD0 && r <= 0xFDEF) ||
			r&0xFFFE == 0xFFFE ||
			r == 0x00AD || r == 0x034F || r == 0x17B4 || r == 0x17B5 ||
			r == 0x2028 || r == 0x2029 || r == 0x2800 || r == 0xFFFC ||
			r == 0x115F || r == 0x1160 || r == 0x3164 || r == 0xFFA0:
			return true
		}
	}
	if 3*joiners > letters {
		return true
	}
	// Repetition of a shorter unit, exact or case-folded.
	folded := []rune(strings.ToLower(passphrase))
	for unit := 1; unit*2 <= n; unit++ {
		if n%unit != 0 {
			continue
		}
		repeats := true
		for i := unit; i < n; i++ {
			if folded[i] != folded[i%unit] {
				repeats = false
				break
			}
		}
		if repeats {
			return true
		}
	}
	// Near-repetition: a unit repeated with a few characters
	// changed is the same guess with a tweak. Only units of
	// 4+ runes repeated at least twice count, and the mismatch
	// budget is small, so ordinary sentences do not trip it.
	for unit := 4; unit*2 <= n; unit++ {
		mismatches := 0
		for i := unit; i < n; i++ {
			if folded[i] != folded[i%unit] {
				mismatches++
			}
		}
		if mismatches <= max(1, n/10) {
			return true
		}
	}
	// Common patterns on the leet/separator-folded form.
	normalized := foldPassphraseForCommonCheck(passphrase)
	normalizedRunes := []rune(normalized)
	m := len(normalizedRunes)
	// Aggregate dictionary coverage (rounds 8-9): the per-word
	// waiver below judges each listed word alone, so a
	// passphrase CONSTRUCTED from listed words
	// ("passwordqwertyiloveyoumichaeljordan", the pangram)
	// waived every word individually. Exact/reverse AND
	// mutated (insertion / edit-1) occurrence intervals are
	// collected and judged in aggregate after the loop, with
	// no waiver: mutating every word by one character
	// ("passwprdqwertxiloveyoxmichaex") is the same
	// construction, not four coincidences. A mutated interval
	// counts only when adjacency-supported — another listed
	// word's interval (exact or mutated, different word)
	// starts within 2 runes after it ends or ends within 2
	// runes before it starts, as tiling a construction does.
	// Unsupported mutated intervals are phantoms inside
	// ordinary words ("karen"/"lauren" reversed-mutated
	// inside "general kenobi") and must not false-reject a
	// sentence. Distinct counting is deduplicated by word
	// string: the list contains "jordan" twice (kept, so the
	// frontend mirror list is unchanged), and counting it
	// twice would inflate distinctCovered toward a false
	// reject.
	type wordInterval struct {
		word       string
		start, end int
	}
	var exactIntervals, mutatedIntervals []wordInterval
	for wi, common := range commonPassphraseWords {
		reversed := commonPassphraseWordsReversed[wi]
		commonRunes := []rune(common)
		reversedRunes := []rune(reversed)
		exact := append(
			runeOccurrences(normalizedRunes, commonRunes),
			runeOccurrences(normalizedRunes, reversedRunes)...)
		// The word itself, its reverse ("drowssap"), and either
		// with up to two inserted characters ("passxword",
		// "drowxssap", "pa55word" after leet fold) are the same
		// dictionary guess.
		mutated := append(
			insertionIntervals(normalizedRunes, commonRunes, 2),
			insertionIntervals(normalizedRunes, reversedRunes, 2)...)
		if len(common) >= 6 && isAllLetters(common) {
			// One substitution ("passwprd") or one deletion
			// ("pasword"), either direction, is edit distance
			// 1 from the dictionary word. Restricted to
			// alphabetic words of 6+ letters: edit-1 windows
			// of short or numeric entries ("admin", "123456")
			// match ordinary text/dates too readily.
			mutated = append(mutated,
				substitutionIntervals(normalizedRunes, commonRunes)...)
			mutated = append(mutated,
				substitutionIntervals(normalizedRunes, reversedRunes)...)
			mutated = append(mutated,
				deletionIntervals(normalizedRunes, commonRunes)...)
			mutated = append(mutated,
				deletionIntervals(normalizedRunes, reversedRunes)...)
		}
		if len(exact)+len(mutated) == 0 {
			continue
		}
		// Waiver: a long passphrase merely containing a common
		// word, where the word covers at most 30% of the
		// folded form and at least 20 folded runes remain
		// outside it, is a different proposition. Repetition
		// was already rejected above, so "Password123!" twice
		// can never reach the waiver. Waived words still count
		// toward aggregate coverage below.
		if n < 28 || float64(len(commonRunes)) > 0.30*float64(m) ||
			m-len(commonRunes) < 20 {
			return true
		}
		for _, iv := range exact {
			exactIntervals = append(exactIntervals,
				wordInterval{common, iv[0], iv[1]})
		}
		for _, iv := range mutated {
			mutatedIntervals = append(mutatedIntervals,
				wordInterval{common, iv[0], iv[1]})
		}
	}
	covered := make([]bool, m)
	coveredRunes, distinctCovered := 0, 0
	distinctCoveredWords := map[string]bool{}
	coverInterval := func(iv wordInterval) {
		if !distinctCoveredWords[iv.word] {
			distinctCoveredWords[iv.word] = true
			distinctCovered++
		}
		for i := iv.start; i < iv.end; i++ {
			if !covered[i] {
				covered[i] = true
				coveredRunes++
			}
		}
	}
	for _, iv := range exactIntervals {
		coverInterval(iv)
	}
	// Adjacency support for mutated intervals, via the words
	// of intervals starting/ending at each position.
	startWords := map[int]map[string]bool{}
	endWords := map[int]map[string]bool{}
	for _, iv := range append(exactIntervals, mutatedIntervals...) {
		if startWords[iv.start] == nil {
			startWords[iv.start] = map[string]bool{}
		}
		startWords[iv.start][iv.word] = true
		if endWords[iv.end] == nil {
			endWords[iv.end] = map[string]bool{}
		}
		endWords[iv.end][iv.word] = true
	}
	for _, iv := range mutatedIntervals {
		supported := false
		for d := 0; d <= 2 && !supported; d++ {
			for word := range startWords[iv.end+d] {
				if word != iv.word {
					supported = true
				}
			}
			for word := range endWords[iv.start-d] {
				if word != iv.word {
					supported = true
				}
			}
		}
		if supported {
			coverInterval(iv)
		}
	}
	// Word sequences: counting words, NATO alphabet, months,
	// weekdays, ordinals, colors (English and Indonesian),
	// and month/weekday abbreviations in order — forward or
	// reverse, separator-tolerant ("one1two1three",
	// "onexx twoxx threexx") — are sequences, not
	// passphrases. Judged in aggregate (round 9): two
	// sequences summed, or a sequence used as predictable
	// filler diluting dictionary coverage, is the same
	// construction as one long run. Short passphrases are
	// condemned by any 3-word run; longer ones by coverage,
	// so a sentence merely mentioning "one two three"
	// survives but "onetwothreefourfivesixseveneight" and
	// dictionary words padded with "janfebmarapr" do not.
	seqIntervals, seqUnion, seqMaxWords := wordSequenceRuns(normalizedRunes)
	if seqMaxWords >= 3 && n < 28 {
		return true
	}
	if m > 0 {
		combined := make([]bool, m)
		copy(combined, covered)
		combinedRunes := coveredRunes
		for _, iv := range seqIntervals {
			for i := iv[0]; i < iv[1]; i++ {
				if !combined[i] {
					combined[i] = true
					combinedRunes++
				}
			}
		}
		// >= 60% dictionary/sequence-built; >= 50% with at
		// least two contributing words/runs; 3+ distinct
		// listed words / sequence runs covering >= 40%; a
		// sequence union alone covering >= 50%, or 2+
		// sequence runs covering >= 40%: construction, not
		// coincidence.
		if combinedRunes*5 >= m*3 ||
			(distinctCovered+len(seqIntervals) >= 2 &&
				combinedRunes*2 >= m) ||
			(distinctCovered+len(seqIntervals) >= 3 &&
				combinedRunes*5 >= m*2) ||
			seqUnion*2 >= m ||
			(len(seqIntervals) >= 2 && seqUnion*5 >= m*2) {
			return true
		}
	}
	// Dictionary word + year/digit tail, generically: a
	// single alphabetic core (any word, listed or not) with
	// a digit run and a small tail is the classic guessable
	// shape ("January2025!", "Elephant--2025!Kx",
	// "2025Elephant!Kx9", "May2025!Kx9#mQ2",
	// "!Elephant20250101!Kx", superscript/circled digits, a
	// core split by separators or by combining marks, a
	// year split by separators, a 2-letter core), however
	// the core is spelled and in whatever script the digits
	// are written. Judged on the original runes at ANY
	// length: the shape is anchored to the whole passphrase,
	// so a long sentence merely containing a year has too
	// much tail to match. Two or more word+year occurrences
	// covering half the passphrase (3+ covering 40%), even
	// diluted with filler, are the same construction.
	if isWordYearShape(runes) || wordYearAggregateWeak(runes) {
		return true
	}
	// Caseless-script sequences (Chinese numerals, Hangul
	// jamo/syllable order, hiragana/katakana gojuon) are
	// sequences too: Lo-dominance below must not waive a
	// passphrase that is just the alphabet in order.
	if loSequenceWeak(runes) {
		return true
	}
	// All-words phrases need enough words, however they are
	// separated ("correct.horse.battery",
	// "correct1horse1battery", "!correct horse battery...",
	// five short words "cat dog bird fish frog", titlecase
	// "Correct Giraffe Penguin"): 2-3 tokens need 23+
	// letters unless the tokens themselves look random
	// (long, non-titlecase mixed-case or vowel-poor:
	// "Xkqzvpr mQwztbn"), and 4+ tokens need 20+ total
	// letters. Four substantial words (the classic diceware
	// shape) pass and are judged by the rest.
	if allWordsWeak(runes) {
		return true
	}
	// Core+reverse: a random-looking core followed by its own
	// reverse doubles the length (and the sample entropy) with
	// no extra guesswork. On the normalized form, so separators
	// between core and reverse and leet substitutions do not
	// hide it; up to 4 runes of end padding are trimmed. A core
	// of 6+ runes is required, so ordinary palindromic words
	// ("racecar", "madam") do not trip it.
	if isCorePlusReverse(normalizedRunes) {
		return true
	}
	// Character classes, length-scaled. Caseless letters
	// (category Lo: CJK, Arabic, Hebrew, Thai, Hangul, ...)
	// are their own letter class, not "symbol": a Mandarin
	// or Arabic passphrase is text. Proportion matters both
	// ways (rounds 8-9): token Lo runes among Latin/digits
	// do not mint a class (at least 2 Lo runes AND at least
	// 10% of letters — exactly 2 Lo runes in a long Latin
	// string minted one before), while Lo-dominant text (a
	// spaceless CJK phrase of 12-23 runes) is judged on
	// length+distinct+entropy, not on Latin class counts.
	// Combining marks mint no class at all (round 9): a mark
	// after every base rune ("xkqzvprm" + 8 marks, keycap
	// U+20E3 after digits) inflated length, distinct count,
	// entropy and the symbol class without guesswork. Marks
	// are therefore padding-excluded universally — from
	// classes, distinct, entropy, and the effective length
	// below — while legitimate pointed Hebrew/Arabic, Thai
	// and Indic text is judged on its base letters, which
	// the Lo-dominant waiver still covers. Private-use
	// runes likewise mint no symbol class. Digits are Nd
	// or No (superscript/circled digits are digits, not a
	// second symbol class beside Nd digits).
	var lower, upper, digit, symbol bool
	loRunes := 0
	for _, r := range runes {
		switch {
		case unicode.IsMark(r):
			// Padding class: no class credit.
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case isPassphraseDigit(r):
			digit = true
		case unicode.In(r, unicode.Lo):
			loRunes++
		case unicode.In(r, unicode.Co):
			// Padding class: no class credit.
		default:
			symbol = true
		}
	}
	caseless := loRunes >= 2 && letters > 0 && loRunes*10 >= letters
	classes := 0
	for _, present := range []bool{lower, upper, digit, symbol, caseless} {
		if present {
			classes++
		}
	}
	words := len(strings.Fields(passphrase))
	// Distinct/entropy and the effective length exclude
	// padding runes (marks, joiners, VS16, private-use):
	// they must not inflate any of those metrics, nor push
	// the passphrase over a length threshold.
	counts := map[rune]int{}
	counted := 0
	for _, r := range runes {
		if r == 0x200C || r == 0x200D || r == 0xFE0F ||
			unicode.IsMark(r) || unicode.In(r, unicode.Co) {
			continue
		}
		counts[r]++
		counted++
	}
	// A long passphrase with many distinct runes carries its
	// strength in length+variety even in one class and with
	// no spaces (a 37-rune Mandarin sentence, a long
	// spaceless phrase): distinct count is judged here,
	// entropy below still applies.
	longVaried := counted >= 24 && len(counts) >= 12
	loDominant := letters > 0 && loRunes*5 >= letters*3 &&
		counted >= 12 && len(counts) >= 10
	switch {
	case counted < 16 && classes < 3 && !loDominant:
		return true
	case counted < 24 && classes < 2 && !longVaried && !loDominant:
		return true
	case counted >= 24 && classes < 2 && words < 4 && !longVaried && !loDominant:
		return true
	}
	// Sequence runs, length-scaled by effective length: a
	// 4-run condemns a short passphrase; a long one is
	// judged on proportionally longer runs so an incidental
	// "abcd" inside a sentence survives.
	seqLimit := 4
	if counted >= 20 {
		seqLimit = 6
	}
	if counted >= 32 {
		seqLimit = 8
	}
	if longestSequenceRun(folded) >= seqLimit {
		return true
	}
	if longestKeyboardRun(folded) >= seqLimit {
		return true
	}
	// Keyboard walk (adjacent keys, column/numpad patterns):
	// the limit does not scale with length the way seqLimit
	// does — a column is at most 4 keys, so at counted >= 20
	// the scaled limit of 6/8 could never see
	// "1qaz2wsx3edc..." or a numpad pattern, however long. A
	// walk of 6 (short passphrase) or 8 (longer) adjacent-key
	// steps is a keyboard pattern, not text.
	walkLimit := 6
	if counted >= 20 {
		walkLimit = 8
	}
	if longestKeyboardWalk(folded) >= walkLimit {
		return true
	}
	// Distinct runes + per-rune Shannon entropy over the
	// counted (non-padding) runes.
	if len(counts) < 6 || counted == 0 {
		return true
	}
	entropyPerRune := 0.0
	for _, c := range counts {
		p := float64(c) / float64(counted)
		entropyPerRune -= p * math.Log2(p)
	}
	// A 12-rune passphrase's sample entropy tops out at
	// 12*log2(12) ~= 43 bits (all runes distinct), so the
	// 40-bit floor false-rejects a genuinely random 12-rune
	// four-class password with two repeated pairs (~39 bits).
	// Its true entropy over a four-class alphabet is far
	// higher; relax the floor to 36 for exactly that shape.
	entropyFloor := 40.0
	if counted == 12 && classes == 4 {
		entropyFloor = 36
	}
	return entropyPerRune*float64(counted) < entropyFloor
}

// isEmojiBase reports whether r can flank a ZWJ / carry VS16
// in a legitimate emoji sequence: other-symbol category, the
// misc-symbols/dingbats block, or the pictographic planes
// (skin-tone modifiers included, so "👨🏽‍👩" passes).
// Frontend mirror: same ranges + \p{So}.
func isEmojiBase(r rune) bool {
	return unicode.In(r, unicode.So) ||
		(r >= 0x2600 && r <= 0x27BF) ||
		(r >= 0x1F000 && r <= 0x1FAFF)
}

// runeOccurrences returns every [start,end) interval where
// needle occurs in haystack (overlapping included).
func runeOccurrences(haystack, needle []rune) [][2]int {
	if len(needle) == 0 || len(haystack) < len(needle) {
		return nil
	}
	var out [][2]int
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			out = append(out, [2]int{i, i + len(needle)})
		}
	}
	return out
}

// isPassphraseDigit reports whether r is a digit for
// word+year shapes and the digit class: category Nd in any
// script, or No (superscript, circled and similar digits,
// which NFKC folds to ASCII digits in the normalized form
// but the original-rune shape check must not exempt).
// Frontend mirror: \p{Nd} or \p{No}.
func isPassphraseDigit(r rune) bool {
	return unicode.In(r, unicode.Nd, unicode.No)
}

// scanLetterChunk scans a letter chunk starting at start:
// letters with combining marks attached (Indic/Thai/Hebrew/
// Arabic cores are split by marks, not ended by them).
// Returns the end index and the letter count (marks do not
// count as letters).
func scanLetterChunk(runes []rune, start int) (end, letters int) {
	i := start
	for i < len(runes) &&
		(unicode.IsLetter(runes[i]) || (letters > 0 && unicode.IsMark(runes[i]))) {
		if unicode.IsLetter(runes[i]) {
			letters++
		}
		i++
	}
	return i, letters
}

// isCoreSeparator: a rune that can separate core, digits and
// split chunks — neither letter, digit nor mark.
func isCoreSeparator(r rune) bool {
	return !unicode.IsLetter(r) && !isPassphraseDigit(r) &&
		!unicode.IsMark(r)
}

type coreCandidate struct {
	end     int
	letters int
}

// letterCoreCandidates returns the letter core starting at
// start, plain and split by 1-2 separators into two chunks
// ("Ele phant", "Ele-phant"): splitting the core is the
// same word. The split candidate comes first; callers try
// both and judge what follows each.
func letterCoreCandidates(runes []rune, start int) []coreCandidate {
	end, letters := scanLetterChunk(runes, start)
	if letters == 0 {
		return nil
	}
	out := []coreCandidate{{end, letters}}
	if sepEnd := skipCoreSeparators(runes, end, 2); sepEnd > end &&
		sepEnd < len(runes) && unicode.IsLetter(runes[sepEnd]) {
		end2, letters2 := scanLetterChunk(runes, sepEnd)
		out = append([]coreCandidate{{end2, letters + letters2}}, out...)
	}
	return out
}

// parseDigitRun scans a digit run starting at start: digits
// (Nd/No, marks attached as in keycap sequences) optionally
// split by 1-2 separators into up to three chunks
// ("20-25", "2025-01-01" — splitting the year is the same
// date). Returns the end index and the digit count.
func parseDigitRun(runes []rune, start int) (end, digits int) {
	i := start
	for splits := 0; ; splits++ {
		chunk := 0
		for i < len(runes) &&
			(isPassphraseDigit(runes[i]) || (chunk > 0 && unicode.IsMark(runes[i]))) {
			if isPassphraseDigit(runes[i]) {
				digits++
				chunk++
			}
			i++
		}
		if chunk == 0 {
			break
		}
		if sepEnd := skipCoreSeparators(runes, i, 2); splits < 2 &&
			sepEnd > i && sepEnd < len(runes) &&
			isPassphraseDigit(runes[sepEnd]) {
			i = sepEnd // the split separators
			continue
		}
		break
	}
	return i, digits
}

// skipCoreSeparators skips up to max separator runes.
func skipCoreSeparators(runes []rune, start, max int) int {
	i := start
	for i < len(runes) && i-start < max && isCoreSeparator(runes[i]) {
		i++
	}
	return i
}

// isWordYearShape reports the word+year/digits shape anchored
// to the whole passphrase, in either order, with an optional
// symbol prefix (up to 6 runes), up to three separators
// between core and digits, and a small tail:
// "Elephant2025!Kx", "Elephant--2025!Kx", "!Elephant2025!Kx",
// "2025Elephant!Kx9", "Elephant20250101!Kx" (8-digit date),
// "Elephant1899!Kx9" (any digit run, not only 1900-2099),
// short cores with a year-like run and a longer tail
// ("May2025!Kx9#mQ2", "Al2025!Kx9#mQ2" — 2-letter cores
// count), split cores/years ("Ele phant2025!Kx",
// "Elephant20-25!Kx"), and cores split by combining marks
// (Indic/Thai). Digits are Nd/No in any script
// (Arabic-Indic, fullwidth, Devanagari, superscript,
// circled): the old r-'0' year computation silently
// exempted them. Frontend mirror: same judgement.
func isWordYearShape(runes []rune) bool {
	n := len(runes)
	start := skipCoreSeparators(runes, 0, 6)
	// Core-first: core, up to three separators, digits, tail.
	for _, core := range letterCoreCandidates(runes, start) {
		if core.letters < 2 {
			continue
		}
		j := skipCoreSeparators(runes, core.end, 3)
		end, digits := parseDigitRun(runes, j)
		if digits >= 2 && digits <= 8 {
			tail := n - end
			if tail <= 3 || (core.letters <= 5 && digits >= 4 && tail <= 8) {
				return true
			}
		}
	}
	// Digits-first: digits, up to three separators, core, tail.
	if end, digits := parseDigitRun(runes, start); digits >= 2 && digits <= 8 {
		j := skipCoreSeparators(runes, end, 3)
		for _, core := range letterCoreCandidates(runes, j) {
			if core.letters < 2 {
				continue
			}
			tail := n - core.end
			if tail <= 4 || (core.letters <= 5 && digits >= 4 && tail <= 8) {
				return true
			}
		}
	}
	return false
}

// wordYearAggregateWeak reports the constructed-from-
// word+year shape: 2+ occurrences of (core, up to two
// separators, 2-8 digits) covering at least half the
// passphrase, or 3+ covering at least 40% — filler dilution
// does not save it ("January2025!February2025!Kx9#mQ2#zP7").
// A 2-letter core needs a 4+ digit run in aggregate, so
// ordinary short words before numbers in a sentence do not
// count. Occurrences are scanned left to right,
// non-overlapping.
func wordYearAggregateWeak(runes []rune) bool {
	n := len(runes)
	occurrences, covered := 0, 0
	for i := 0; i < n; {
		if !unicode.IsLetter(runes[i]) {
			i++
			continue
		}
		matched := false
		for _, core := range letterCoreCandidates(runes, i) {
			if core.letters < 2 {
				continue
			}
			j := skipCoreSeparators(runes, core.end, 3)
			end, digits := parseDigitRun(runes, j)
			if digits >= 2 && digits <= 8 &&
				(core.letters >= 3 || digits >= 4) {
				occurrences++
				covered += end - i
				i = end
				matched = true
				break
			}
		}
		if !matched {
			end, _ := scanLetterChunk(runes, i)
			i = end
		}
	}
	return (occurrences >= 2 && covered*2 >= n) ||
		(occurrences >= 3 && covered*5 >= n*2)
}

// wordSequences are ordered word lists whose consecutive runs
// (3+ words, forward or reverse, separator-tolerant) are
// weak. Month/weekday abbreviations live here, NOT in
// commonPassphraseWords: as dictionary entries their short
// substrings ("jan", "mar", "sun") would match ordinary
// text, but three of them in order are a sequence.
// Frontend mirror: copy exactly.
var wordSequences = [][]string{
	{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"},
	{"first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth", "ninth", "tenth", "eleventh", "twelfth"},
	{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliett", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango", "uniform", "victor", "whiskey", "xray", "yankee", "zulu"},
	{"january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"},
	{"monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"},
	{"red", "orange", "yellow", "green", "blue", "indigo", "violet"},
	{"satu", "dua", "tiga", "empat", "lima", "enam", "tujuh", "delapan", "sembilan", "sepuluh"},
	{"januari", "februari", "maret", "april", "mei", "juni", "juli", "agustus", "september", "oktober", "november", "desember"},
	{"senin", "selasa", "rabu", "kamis", "jumat", "sabtu", "minggu"},
	// Month/weekday abbreviations (English + Indonesian).
	{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"},
	{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sept", "oct", "nov", "dec"},
	{"mon", "tue", "wed", "thu", "fri", "sat", "sun"},
	{"mon", "tues", "wed", "thurs", "fri", "sat", "sun"},
	{"jan", "feb", "mar", "apr", "mei", "jun", "jul", "agu", "sep", "okt", "nov", "des"},
	{"jan", "feb", "mar", "apr", "mei", "jun", "jul", "ags", "sep", "okt", "nov", "des"},
	{"sen", "sel", "rab", "kam", "jum", "sab", "min"},
	// Indonesian rainbow colors.
	{"merah", "jingga", "kuning", "hijau", "biru", "nila", "ungu"},
	{"merah", "oranye", "kuning", "hijau", "biru", "nila", "ungu"},
}

type sequenceRun struct {
	start, end, words int
}

// pickSequenceRuns selects non-overlapping runs, longest
// (most items, then longest span) first, and returns their
// intervals, union length and largest item count. Shared by
// word sequences and Lo sequences so two separate sequences
// sum in aggregate while overlapping alternatives for the
// same span count once.
func pickSequenceRuns(runs []sequenceRun, total int) (intervals [][2]int, union, maxItems int) {
	sort.Slice(runs, func(a, b int) bool {
		if runs[a].words != runs[b].words {
			return runs[a].words > runs[b].words
		}
		if runs[a].end-runs[a].start != runs[b].end-runs[b].start {
			return runs[a].end-runs[a].start > runs[b].end-runs[b].start
		}
		return runs[a].start < runs[b].start
	})
	covered := make([]bool, total)
	for _, run := range runs {
		overlap := false
		for i := run.start; i < run.end; i++ {
			if covered[i] {
				overlap = true
				break
			}
		}
		if overlap {
			continue
		}
		intervals = append(intervals, [2]int{run.start, run.end})
		if run.words > maxItems {
			maxItems = run.words
		}
		for i := run.start; i < run.end; i++ {
			covered[i] = true
			union++
		}
	}
	return intervals, union, maxItems
}

// wordSequenceRuns returns the picked non-overlapping runs
// of 3+ consecutive sequence words (either direction) in
// normalized, their union coverage and the longest run's
// word count. Between consecutive words a gap of one rune
// (any: the "1" in "one1two", folded to i) or 2-3 identical
// runes ("onexx twoxx", "one11two11") is tolerated —
// inserting filler between sequence words is the same
// sequence. The span includes the gaps.
func wordSequenceRuns(normalized []rune) (intervals [][2]int, union, maxWords int) {
	var runs []sequenceRun
	for _, seq := range wordSequences {
		for _, dir := range []int{1, -1} {
			for start := 0; start < len(seq); start++ {
				for _, occ := range runeOccurrences(normalized, []rune(seq[start])) {
					bestWords, bestEnd := 1, occ[1]
					var extend func(idx, pos, words int)
					extend = func(idx, pos, words int) {
						if words > bestWords ||
							(words == bestWords && pos > bestEnd) {
							bestWords, bestEnd = words, pos
						}
						next := idx + dir
						if next < 0 || next >= len(seq) {
							return
						}
						nextWord := []rune(seq[next])
						for gap := 0; gap <= 3; gap++ {
							s := pos + gap
							e := s + len(nextWord)
							if e > len(normalized) {
								continue
							}
							if gap >= 2 {
								same := true
								for k := pos + 1; k < pos+gap; k++ {
									if normalized[k] != normalized[pos] {
										same = false
									}
								}
								if !same {
									continue
								}
							}
							match := true
							for k := range nextWord {
								if normalized[s+k] != nextWord[k] {
									match = false
									break
								}
							}
							if match {
								extend(next, e, words+1)
							}
						}
					}
					extend(start, occ[1], 1)
					if bestWords >= 3 {
						runs = append(runs,
							sequenceRun{occ[0], bestEnd, bestWords})
					}
				}
			}
		}
	}
	return pickSequenceRuns(runs, len(normalized))
}

// loSequences are ordered caseless-script alphabets/numerals
// whose consecutive runs are sequences, not text: Chinese
// numerals, Hangul jamo and syllable order, hiragana and
// katakana gojuon. Frontend mirror: copy exactly.
var loSequences = [][]rune{
	[]rune("零一二三四五六七八九十百千万"),
	[]rune("ㄱㄴㄷㄹㅁㅂㅅㅇㅈㅊㅋㅌㅍㅎ"),
	[]rune("가나다라마바사아자차카타파하"),
	[]rune("あいうえおかきくけこさしすせそたちつてとなにぬねのはひふへほまみむめもやゆよらりるれろわをん"),
	[]rune("アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワヲン"),
}

// loSequenceWeak reports a caseless-script sequence run:
// 4+ consecutive list items (either direction, up to two
// non-letter runes between items, so spaced lists count)
// whose length is large for the effective (non-padding)
// length — the same 4/6/8 limits as codepoint sequences —
// or picked runs covering half the effective length, or 2+
// picked runs covering 40%. Lo-dominance must not waive the
// alphabet in order.
func loSequenceWeak(runes []rune) bool {
	effective := 0
	for _, r := range runes {
		if r == 0x200C || r == 0x200D || r == 0xFE0F ||
			unicode.IsMark(r) || unicode.In(r, unicode.Co) {
			continue
		}
		effective++
	}
	if effective == 0 {
		return false
	}
	limit := 4
	if effective >= 20 {
		limit = 6
	}
	if effective >= 32 {
		limit = 8
	}
	var runs []sequenceRun
	for _, seq := range loSequences {
		for _, dir := range []int{1, -1} {
			for start := 0; start < len(seq); start++ {
				for pos, r := range runes {
					if r != seq[start] {
						continue
					}
					bestItems, bestEnd := 1, pos+1
					var extend func(idx, end, items int)
					extend = func(idx, end, items int) {
						if items > bestItems ||
							(items == bestItems && end > bestEnd) {
							bestItems, bestEnd = items, end
						}
						next := idx + dir
						if next < 0 || next >= len(seq) {
							return
						}
						for gap := 0; gap <= 3; gap++ {
							s := end + gap
							if s >= len(runes) || runes[s] != seq[next] {
								continue
							}
							gapOK := true
							for k := end; k < s; k++ {
								if unicode.IsLetter(runes[k]) {
									gapOK = false
									break
								}
							}
							if gapOK {
								extend(next, s+1, items+1)
							}
						}
					}
					extend(start, pos+1, 1)
					if bestItems >= 4 {
						runs = append(runs,
							sequenceRun{pos, bestEnd, bestItems})
					}
				}
			}
		}
	}
	intervals, _, maxItems := pickSequenceRuns(runs, len(runes))
	if maxItems >= limit {
		return true
	}
	// Coverage over effective runes only: padding between
	// items must not dilute it.
	union := 0
	for _, iv := range intervals {
		for i := iv[0]; i < iv[1]; i++ {
			r := runes[i]
			if r == 0x200C || r == 0x200D || r == 0xFE0F ||
				unicode.IsMark(r) || unicode.In(r, unicode.Co) {
				continue
			}
			union++
		}
	}
	return union*2 >= effective ||
		(len(intervals) >= 2 && union*5 >= effective*2)
}

// allWordsWeak judges the all-letter-tokens shape, however
// separated: tokens are letter chunks (marks attached, not
// counted as letters) and every separator run must look
// like a word separator — a single non-letter rune (space,
// punctuation, symbol or digit: "correct.horse.battery",
// "correct1horse1battery"), or 2-4 runes of space/
// punctuation, all digits, or one repeated rune
// ("correct, horse", "correct--horse", "correct123horse").
// Leading/trailing separator runs of up to 6 runes count
// ("!correct horse battery..."). Mixed digit+symbol
// separator runs ("Tr7!kQ9#mZ2$xW") are a random mixed
// password, not all-words. 2-3 tokens need 23+ total
// letters ("Correct Giraffe Penguin" is 21) unless every
// token looks random; 4+ tokens need 20+ total letters
// ("cat dog bird fish frog" is 15) unless every token
// looks random.
func allWordsWeak(runes []rune) bool {
	var tokens [][]rune
	var tokenLetters []int
	i := 0
	leading := 0
	for i < len(runes) && !unicode.IsLetter(runes[i]) {
		i++
		leading++
	}
	if leading > 6 {
		return false
	}
	for i < len(runes) {
		start := i
		end, letters := scanLetterChunk(runes, i)
		tokens = append(tokens, runes[start:end])
		tokenLetters = append(tokenLetters, letters)
		i = end
		if i >= len(runes) {
			break
		}
		sepStart := i
		for i < len(runes) && !unicode.IsLetter(runes[i]) {
			i++
		}
		sep := runes[sepStart:i]
		if i >= len(runes) {
			if len(sep) > 6 {
				return false
			}
			break
		}
		if !allWordsSeparatorOK(sep) {
			return false
		}
	}
	if len(tokens) < 2 {
		return false
	}
	total := 0
	for _, letters := range tokenLetters {
		total += letters
	}
	if len(tokens) <= 3 {
		if total >= 23 {
			return false
		}
		for idx, tok := range tokens {
			if tokenLetters[idx] < 6 || !tokenLooksRandom(tok) {
				return true
			}
		}
		return false
	}
	if total >= 20 {
		return false
	}
	for idx, tok := range tokens {
		if tokenLetters[idx] < 3 || !tokenLooksRandom(tok) {
			return true
		}
	}
	return false
}

// allWordsSeparatorOK: see allWordsWeak.
func allWordsSeparatorOK(sep []rune) bool {
	if len(sep) == 1 {
		return true
	}
	if len(sep) > 4 {
		return false
	}
	spacePunct, digits, same := true, true, true
	for _, r := range sep {
		if !unicode.IsSpace(r) && !unicode.In(r, unicode.P) {
			spacePunct = false
		}
		if !isPassphraseDigit(r) {
			digits = false
		}
		if r != sep[0] {
			same = false
		}
	}
	return spacePunct || digits || same
}

// tokenLooksRandom: non-titlecase mixed case (an uppercase
// letter after the first, with lowercase present), or a
// vowel ratio at most 20% (vowels aeiou, either case) —
// "Xkqzvpr" and "mQwztbn" yes, "Correct" (titlecase is
// just a capitalized word) and "correct" no.
func tokenLooksRandom(tok []rune) bool {
	lower, upperAfterFirst, vowels, letters := false, false, 0, 0
	for _, r := range tok {
		if !unicode.IsLetter(r) {
			continue
		}
		if unicode.IsLower(r) {
			lower = true
		}
		if unicode.IsUpper(r) && letters > 0 {
			upperAfterFirst = true
		}
		letters++
		switch r {
		case 'a', 'e', 'i', 'o', 'u', 'A', 'E', 'I', 'O', 'U':
			vowels++
		}
	}
	return (lower && upperAfterFirst) || vowels*5 <= letters
}

// foldPassphraseForCommonCheck lowercases, maps common leet
// substitutions back to letters, and drops separators, so
// "P@ss-w0rd!", "pass_word" and "Ch@ng3Me" fold to the common
// words they disguise.
func foldPassphraseForCommonCheck(passphrase string) string {
	var b strings.Builder
	// NFKC first: fullwidth and other compatibility forms
	// ("ｐａｓｓｗｏｒｄ") fold to ASCII. Then homoglyphs that
	// NFKC leaves alone (Cyrillic/Greek lookalikes) map to the
	// Latin letter they imitate.
	for _, r := range strings.ToLower(norm.NFKC.String(passphrase)) {
		if latin, ok := homoglyphFold[r]; ok {
			r = latin
		}
		switch r {
		case '@', '4':
			b.WriteRune('a')
		case '0':
			b.WriteRune('o')
		case '1', '!', '|':
			b.WriteRune('i')
		case '3':
			b.WriteRune('e')
		case '5', '$':
			b.WriteRune('s')
		case '7':
			b.WriteRune('t')
		case '8':
			b.WriteRune('b')
		default:
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				b.WriteRune(r)
			}
			// Separators/punctuation are dropped entirely.
		}
	}
	return b.String()
}

// homoglyphFold maps common Cyrillic/Greek lookalike letters
// and Latin small-capital letters (which NFKC leaves alone:
// "ᴘᴀꜱꜱᴡᴏʀᴅ" is "password" to a reader) to the Latin
// letters they imitate in dictionary words.
var homoglyphFold = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y',
	'х': 'x', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't', 'в': 'b',
	'ѕ': 's', 'і': 'i', 'ј': 'j', 'ԁ': 'd', 'ɡ': 'g', 'ⅼ': 'l',
	'ο': 'o', 'α': 'a', 'ρ': 'p', 'τ': 't', 'υ': 'u',
	'χ': 'x', 'κ': 'k', 'ν': 'v', 'ι': 'i',
	// Small capitals (no small-capital X exists; U+02E3
	// modifier small x NFKC-folds to x already).
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f',
	'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l',
	'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r',
	'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y',
	'ᴢ': 'z',
}

// insertionIntervals returns every span where needle appears
// in haystack as a subsequence with at most maxExtra extra
// runes inserted inside the span — a dictionary word with a
// few characters inserted ("passxword"). Greedy matching
// from each start, as the span must stay local
// (<= len(needle)+maxExtra) to count as the same word.
func insertionIntervals(h, n []rune, maxExtra int) [][2]int {
	if len(n) == 0 || len(h) < len(n) {
		return nil
	}
	var out [][2]int
	for start := 0; start < len(h); start++ {
		if h[start] != n[0] {
			continue
		}
		matched, extra, end := 1, 0, start+1
		for i := start + 1; i < len(h) && matched < len(n); i++ {
			if h[i] == n[matched] {
				matched++
			} else {
				extra++
				if extra > maxExtra {
					break
				}
			}
			end = i + 1
		}
		if matched == len(n) {
			out = append(out, [2]int{start, end})
		}
	}
	return out
}

func isAllLetters(s string) bool {
	for _, r := range s {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	return len(s) > 0
}

// substitutionIntervals returns every same-length window of
// haystack differing from needle in exactly one position
// ("passwprd" for "password"). Exact matches are the
// caller's plain occurrence check.
func substitutionIntervals(h, n []rune) [][2]int {
	if len(n) < 2 || len(h) < len(n) {
		return nil
	}
	var out [][2]int
	for start := 0; start+len(n) <= len(h); start++ {
		// A one-substitution window must match at the first or
		// the second position; skip the rest cheaply.
		if h[start] != n[0] && h[start+1] != n[1] {
			continue
		}
		mismatches := 0
		for i := range n {
			if h[start+i] != n[i] {
				mismatches++
				if mismatches > 1 {
					break
				}
			}
		}
		if mismatches == 1 {
			out = append(out, [2]int{start, start + len(n)})
		}
	}
	return out
}

// deletionIntervals returns every occurrence of needle with
// exactly one rune deleted ("pasword" for "password").
// Identical deletion variants (repeated letters) count once.
func deletionIntervals(haystack, n []rune) [][2]int {
	var out [][2]int
	seen := map[string]bool{}
	variant := make([]rune, 0, len(n)-1)
	for i := range n {
		variant = append(variant[:0], n[:i]...)
		variant = append(variant, n[i+1:]...)
		if seen[string(variant)] {
			continue
		}
		seen[string(variant)] = true
		out = append(out, runeOccurrences(haystack, variant)...)
	}
	return out
}

// isCorePlusReverse reports whether the normalized passphrase
// is a core of 6+ runes followed by its reverse (optionally
// with one middle rune and up to 4 runes of padding trimmed
// from the two ends combined) — i.e. a palindrome of length
// >= 12 after that trim.
func isCorePlusReverse(runes []rune) bool {
	if len(runes) < 12 {
		return false
	}
	for trimLeft := 0; trimLeft <= 4; trimLeft++ {
		for trimRight := 0; trimLeft+trimRight <= 4; trimRight++ {
			s := runes[trimLeft : len(runes)-trimRight]
			if len(s) < 12 {
				continue
			}
			palindrome := true
			for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
				if s[i] != s[j] {
					palindrome = false
					break
				}
			}
			if palindrome {
				return true
			}
		}
	}
	return false
}

// longestSequenceRun returns the longest run of runes advancing
// by a constant non-zero step of magnitude 1 to 4 ("abcd",
// "9876", "acegikmo", "adgjmps", "aeimquy"). Case is folded by
// the caller.
func longestSequenceRun(folded []rune) int {
	if len(folded) == 0 {
		return 0
	}
	best, run, step := 1, 1, 0
	for i := 1; i < len(folded); i++ {
		d := int(folded[i]) - int(folded[i-1])
		if d != 0 && d >= -4 && d <= 4 {
			if d == step {
				run++
			} else {
				run, step = 2, d
			}
			if run > best {
				best = run
			}
		} else {
			run, step = 1, 0
		}
	}
	return best
}

// longestKeyboardRun returns the longest run that walks a QWERTY
// row in either direction ("qwerty", "asdfgh", "zxcvbn", and
// their reverses), which codepoint sequences do not capture.
// keyboardRowPositions: row/column strings with each key's
// index, precomputed once instead of per weak check.
var keyboardRowPositions = func() []map[rune]int {
	rows := []string{"1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm",
		"1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm", "8ik", "9ol", "0p"}
	out := make([]map[rune]int, len(rows))
	for i, row := range rows {
		pos := map[rune]int{}
		for ci, r := range row {
			pos[r] = ci
		}
		out[i] = pos
	}
	return out
}()

func longestKeyboardRun(folded []rune) int {
	best := 0
	for _, pos := range keyboardRowPositions {
		run, dir, prev := 0, 0, -2
		for _, r := range folded {
			col, ok := pos[r]
			if !ok {
				run, dir, prev = 0, 0, -2
				continue
			}
			if col-prev == 1 || col-prev == -1 {
				d := col - prev
				if d == dir {
					run++
				} else {
					run, dir = 2, d
				}
			} else {
				run, dir = 1, 0
			}
			prev = col
			if run > best {
				best = run
			}
		}
	}
	return best
}

// keyboardShiftFold maps shifted main-layout symbols to the
// unshifted key, so "!QAZ" walks the same column as "1qaz".
var keyboardShiftFold = map[rune]rune{
	'~': '`', '!': '1', '@': '2', '#': '3', '$': '4', '%': '5',
	'^': '6', '&': '7', '*': '8', '(': '9', ')': '0', '_': '-',
	'+': '=', '{': '[', '}': ']', '|': '\\', ':': ';', '"': '\'',
	'<': ',', '>': '.', '?': '/',
}

// keyboardLayouts are key grids (row strings, x = index in the
// row, y = row index) for adjacency: the main QWERTY block and
// the numpad. Digits appear in both, so a digit step counts as
// adjacent if it is adjacent on either layout.
var keyboardLayouts = [][]string{
	{"`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./"},
	{"789", "456", "123", "0."},
}

// keyboardJumpSegments are ordered key segments whose
// end-to-start transitions continue a keyboard pattern even
// though the keys are not adjacent: main-layout columns
// (with and without the number row, both directions) and
// numpad columns/rows (both directions). Walking "1qaz" then
// jumping z->2 into "2wsx", or numpad "147" jumping 7->2 into
// "258", is one pattern, not two coincidences.
var keyboardJumpSegments = [][]string{
	{"1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm", "8ik", "9ol", "0p"},
	{"zaq1", "xsw2", "cde3", "vfr4", "bgt5", "nhy6", "mju7", "ki8", "lo9", "p0"},
	{"qaz", "wsx", "edc", "rfv", "tgb", "yhn", "ujm", "ik", "ol", "p"},
	{"zaq", "xsw", "cde", "vfr", "bgt", "nhy", "mju", "ki", "lo", "p"},
	{"147", "258", "369"},
	{"741", "852", "963"},
	{"789", "456", "123"},
	{"987", "654", "321"},
}

// longestKeyboardWalk returns the longest substring of folded
// (case-folded by the caller) that walks the keyboard: every
// step moves to an adjacent key (Chebyshev distance 1 on
// either layout, after shift-folding) or takes a
// keyboardJumpSegments end-to-start transition. Repeating the
// same key breaks the walk, as does any rune not on a layout
// (spaces included, so ordinary multi-word passphrases reset
// at every word boundary). This catches the patterns the
// straight row/column run cannot: concatenated columns
// ("1qaz2wsx3edc..."), diagonals, and numpad patterns
// ("147258369", "789456123", snakes like "123654789").
// keyboardAdjacent is the adjacency set (Chebyshev distance
// 1 on either layout, plus jump-segment transitions),
// precomputed once instead of per weak check.
var keyboardAdjacent = func() map[[2]rune]bool {
	adjacent := map[[2]rune]bool{}
	for _, layout := range keyboardLayouts {
		pos := map[rune][2]int{}
		for y, row := range layout {
			for x, r := range row {
				pos[r] = [2]int{x, y}
			}
		}
		for a, pa := range pos {
			for b, pb := range pos {
				if a == b {
					continue
				}
				dx, dy := pa[0]-pb[0], pa[1]-pb[1]
				if dx >= -1 && dx <= 1 && dy >= -1 && dy <= 1 {
					adjacent[[2]rune{a, b}] = true
				}
			}
		}
	}
	for _, segments := range keyboardJumpSegments {
		for i := 0; i+1 < len(segments); i++ {
			from := []rune(segments[i])
			to := []rune(segments[i+1])
			adjacent[[2]rune{from[len(from)-1], to[0]}] = true
		}
	}
	return adjacent
}()

// keyboardKeySet: every key on either layout, precomputed.
var keyboardKeySet = func() map[rune]bool {
	out := map[rune]bool{}
	for _, layout := range keyboardLayouts {
		for _, row := range layout {
			for _, r := range row {
				out[r] = true
			}
		}
	}
	return out
}()

func longestKeyboardWalk(folded []rune) int {
	adjacent := keyboardAdjacent
	key := func(r rune) rune {
		if base, ok := keyboardShiftFold[r]; ok {
			return base
		}
		return r
	}
	best, run := 0, 0
	var prev rune
	for _, r := range folded {
		k := key(r)
		if run > 0 && k != prev && adjacent[[2]rune{prev, k}] {
			run++
		} else if isKeyboardKey(k) {
			run = 1
		} else {
			run = 0
		}
		prev = k
		if run > best {
			best = run
		}
	}
	return best
}

// isKeyboardKey reports whether r (already shift-folded) sits
// on either layout.
func isKeyboardKey(r rune) bool {
	return keyboardKeySet[r]
}

// encryptBackupEnvelope seals plaintext backup JSON under passphrase.
func encryptBackupEnvelope(plaintext []byte, passphrase string) ([]byte, error) {
	return encryptBackupEnvelopeContext(context.Background(), plaintext, passphrase, nil)
}

// encryptBackupEnvelopeContext is encryptBackupEnvelope with
// request-context abandonment of the derivation wait; release
// ownership follows deriveKeyContext (transferred to the
// background goroutine iff errBackupDerivationAbandoned).
func encryptBackupEnvelopeContext(ctx context.Context, plaintext []byte, passphrase string, release func()) ([]byte, error) {
	if backupPassphraseTooLong(normalizeBackupPassphrase(passphrase)) {
		return nil, fmt.Errorf("backup passphrase exceeds %d characters", maxBackupPassphraseRunes)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	var env backupEnvelope
	env.Format = backupEnvelopeFormat
	env.Version = backupEnvelopeVersion
	env.KDF.Name = "argon2id"
	env.KDF.Time = backupKDFTime
	env.KDF.MemoryKiB = backupKDFMemoryKiB
	env.KDF.Parallelism = backupKDFParallelism
	env.KDF.Salt = base64.StdEncoding.EncodeToString(salt)
	env.Cipher.Name = "aes-256-gcm"
	env.Cipher.Nonce = base64.StdEncoding.EncodeToString(nonce)
	key, _, err := env.deriveKeyContext(ctx, normalizeBackupPassphrase(passphrase), release)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	env.Ciphertext = base64.StdEncoding.EncodeToString(
		gcm.Seal(nil, nonce, plaintext, env.aad()))
	// Capped: an envelope over the import limit could not be
	// restored, and the marshal must not expand unbounded inside
	// the export locks (the handler prechecks the exact size, so
	// this only fires for direct callers).
	out, err := marshalIndentCapped(env, maxBackupBytes-1)
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// encryptedBackupEnvelopeSize is the exact byte size of the
// envelope encryptBackupEnvelopeContext produces for a plaintext
// of plaintextLen bytes (indented JSON + trailing newline):
// every header field has a fixed length at export parameters
// (16-byte salt -> 24 base64 chars, 12-byte nonce -> 16), and
// the ciphertext is the plaintext plus the 16-byte GCM tag,
// base64-encoded. Export checks it BEFORE claiming an argon2
// slot or consuming the deferred step-up TOTP code, so a backup
// whose envelope would exceed the import limit is refused
// without burning either; the post-encryption size check stays
// as the backstop.
func encryptedBackupEnvelopeSize(plaintextLen int) int {
	var env backupEnvelope
	env.Format = backupEnvelopeFormat
	env.Version = backupEnvelopeVersion
	env.KDF.Name = "argon2id"
	env.KDF.Time = backupKDFTime
	env.KDF.MemoryKiB = backupKDFMemoryKiB
	env.KDF.Parallelism = backupKDFParallelism
	env.KDF.Salt = strings.Repeat("A", base64.StdEncoding.EncodedLen(16))
	env.Cipher.Name = "aes-256-gcm"
	env.Cipher.Nonce = strings.Repeat("A", base64.StdEncoding.EncodedLen(12))
	header, _ := marshalIndentCapped(env, 4096)
	return len(header) + base64.StdEncoding.EncodedLen(plaintextLen+16) + 1
}

var errBackupDecryption = errors.New("backup decryption failed")

// decryptBackupEnvelope opens an envelope. Every failure —
// wrong passphrase, tampered parameters/ciphertext, malformed
// envelope — is errBackupDecryption (details stay server-side),
// so the client gets one clean 400 and nothing distinguishes a
// wrong passphrase from corruption.
func decryptBackupEnvelope(data []byte, passphrase string) ([]byte, error) {
	env, err := parseBackupEnvelopeHeader(data)
	if err != nil {
		return nil, err
	}
	return decryptParsedBackupEnvelope(env, passphrase)
}

// decryptParsedBackupEnvelope is decryptParsedBackupEnvelopeContext
// with no request context (tests/direct callers).
func decryptParsedBackupEnvelope(env *backupEnvelope, passphrase string) ([]byte, error) {
	return decryptParsedBackupEnvelopeContext(context.Background(), env, passphrase, nil)
}

// decryptParsedBackupEnvelopeContext tries at most TWO
// derivations total: the NFC form first, then — only when it
// can differ and is worth its cost — the fully decomposed
// (NFD) form an envelope created before NFC normalization may
// have been sealed with. The NFD attempt is what makes the
// legacy fallback reachable in the real path: the panel and
// the header reader both NFC-normalize before this point, so
// the raw spelling as sent can never differ from NFC here,
// while NFD(NFC(x)) reproduces a fully decomposed legacy
// spelling. The raw form is therefore not tried as a third
// derivation.
//
// Known limitation, by design: a legacy envelope sealed with a
// MIXED-composition passphrase (some accents composed, some
// decomposed in the original spelling) cannot be opened —
// neither canonical form reproduces that spelling, and the
// header reader's NFC normalization has already discarded it
// before decrypt runs. Such a backup must be re-exported from
// an install that still has the data (or decrypted with a tool
// that derives from the exact original bytes). Fully composed
// and fully decomposed legacy spellings both work.
//
// The NFD fallback is skipped when:
//   - the passphrase has no decomposable runes (NFD == NFC, so
//     it could only repeat the first derivation), or
//   - the envelope's KDF cost (time * memory) exceeds twice a
//     fresh export's: a wrong decomposable passphrase must not
//     double an already-maximal derivation. Legacy envelopes
//     from this app used export-grade parameters, so the gate
//     does not affect them; only a crafted or foreign
//     high-cost envelope loses the fallback.
//
// ctx is checked before each derivation and abandoning a
// derivation wait returns errBackupDerivationAbandoned (see
// deriveKeyContext for release ownership); a disconnect never
// starts the second derivation. Other failures are
// errBackupDecryption, indistinguishable by design.
func decryptParsedBackupEnvelopeContext(ctx context.Context, env *backupEnvelope, passphrase string, release func()) ([]byte, error) {
	if backupPassphraseTooLong(normalizeBackupPassphrase(passphrase)) {
		// Same clean failure as a wrong passphrase, before
		// any argon2 derivation.
		return nil, errBackupDecryption
	}
	nfc := normalizeBackupPassphrase(passphrase)
	forms := []string{nfc}
	if nfd := norm.NFD.String(nfc); nfd != nfc &&
		uint64(env.KDF.Time)*uint64(env.KDF.MemoryKiB) <=
			2*uint64(backupKDFTime)*uint64(backupKDFMemoryKiB) {
		forms = append(forms, nfd)
	}
	for _, form := range forms {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		plaintext, err := decryptBackupEnvelopeOnceContext(ctx, env, form, release)
		if err == nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return plaintext, nil
		}
		if errors.Is(err, errBackupDerivationAbandoned) || ctx.Err() != nil {
			return nil, err
		}
	}
	return nil, errBackupDecryption
}

func decryptBackupEnvelopeOnceContext(ctx context.Context, env *backupEnvelope, passphrase string, release func()) ([]byte, error) {
	key, nonce, err := env.deriveKeyContext(ctx, passphrase, release)
	if err != nil {
		if errors.Is(err, errBackupDerivationAbandoned) || ctx.Err() != nil {
			return nil, err
		}
		return nil, errBackupDecryption
	}
	ciphertext := env.ciphertext
	if ciphertext == nil {
		var derr error
		ciphertext, derr = base64.StdEncoding.DecodeString(env.Ciphertext)
		if derr != nil || len(ciphertext) == 0 {
			return nil, errBackupDecryption
		}
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errBackupDecryption
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errBackupDecryption
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, env.aad())
	if err != nil {
		return nil, errBackupDecryption
	}
	if len(plaintext) > maxBackupBytes {
		return nil, errBackupDecryption
	}
	return plaintext, nil
}

// isEncryptedBackupEnvelope reports whether data is an encrypted
// envelope (vs a plaintext version-1 backup). Only the format
// marker is probed; full validation happens in decrypt.
func isEncryptedBackupEnvelope(data []byte) bool {
	var probe struct {
		Format string `json:"format"`
	}
	return json.Unmarshal(data, &probe) == nil && (probe.Format == backupEnvelopeFormat || probe.Format == legacyBackupEnvelopeFormat)
}

// backupPassphraseFromHeader reads the passphrase proof header:
// base64 of the UTF-8 passphrase bytes, the same convention as
// X-Step-Up-Password-B64 (a raw passphrase header would be
// captured verbatim by header-logging intermediaries, and
// browser fetch cannot send non-Latin1 header values at all).
// present=false means no header (plaintext export / passphrase
// not yet supplied); valid=false means present but undecodable
// or empty.
func backupPassphraseFromHeader(r *http.Request) (passphrase string, present, valid bool) {
	encoded := r.Header.Get(backupPassphraseHeader)
	if encoded == "" {
		return "", false, true
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(encoded); err == nil && len(decoded) > 0 {
			return normalizeBackupPassphrase(string(decoded)), true, true
		}
	}
	return "", true, false
}

// maxBackupBytes is the one backup size limit, shared by import
// (request body cap) and export (refuse to hand out a file import
// would reject as too large — the same unrestorable-backup rule the
// export validator enforces for contents).
const maxBackupBytes = 5 << 20

// errIndentedJSONTooLarge marks a marshalIndentCapped refusal:
// the indented form would exceed the caller's cap.
var errIndentedJSONTooLarge = errors.New("indented JSON too large")

// cappedIndentWriter aborts a write once more than max bytes
// have been written, so an encoder streaming into it cannot grow
// the destination past the cap.
type cappedIndentWriter struct {
	buf      *bytes.Buffer
	max      int
	exceeded bool
}

func (w *cappedIndentWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.max {
		w.exceeded = true
		return 0, errIndentedJSONTooLarge
	}
	return w.buf.Write(p)
}

// marshalIndentCapped is json.MarshalIndent(v, "", "  ") with a
// hard output cap, byte-identical for values under it (the
// encoder's trailing newline is trimmed to match MarshalIndent;
// callers append their own). Backup config/token/service-account
// values travel as json.RawMessage, and indenting a deeply
// nested raw value expands quadratically (one indent run per
// element per level): a few MiB of nested arrays in a stored
// config or a crafted backup would otherwise allocate hundreds
// of MiB inside the config+token locks before the size check
// after the marshal could refuse it. encoding/json buffers the
// whole compact and indented forms internally before writing
// anything, so a capped writer alone would only bound the
// destination, not that allocation; the exact indented size is
// therefore estimated first (indentSizeEstimator, saturating at
// the cap, no allocations on the raw-value scan) and the capped
// writer stays as a second line of defence. The destination
// buffer is grown to the exact estimated size, so the normal
// path pays one scan and no regrowth.
func marshalIndentCapped(v any, maxBytes int) ([]byte, error) {
	est := &indentSizeEstimator{cap: int64(maxBytes)}
	if err := est.value(v, 0); err != nil {
		return nil, err
	}
	if est.exceeded {
		return nil, fmt.Errorf("%w: indented JSON would exceed %d bytes", errIndentedJSONTooLarge, maxBytes)
	}
	var buf bytes.Buffer
	buf.Grow(int(est.total) + 1)
	w := &cappedIndentWriter{buf: &buf, max: maxBytes + 1}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		if w.exceeded || errors.Is(err, errIndentedJSONTooLarge) {
			return nil, fmt.Errorf("%w: indented JSON would exceed %d bytes", errIndentedJSONTooLarge, maxBytes)
		}
		return nil, err
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(out) > maxBytes {
		return nil, fmt.Errorf("%w: indented JSON would exceed %d bytes", errIndentedJSONTooLarge, maxBytes)
	}
	return out, nil
}

// indentSizeEstimator accumulates the exact size of a value as
// rendered by json.MarshalIndent(v, "", "  "), saturating just
// past cap: once exceeded is set every add is a no-op and the
// walks unwind immediately, so a deeply nested raw value is
// refused after O(sqrt(cap)) levels of indentation instead of
// after materialising its expansion. It knows the shapes the
// backup paths marshal (backupFile, backupEnvelope, raw-message
// maps, token records and their scalar/slice fields); unknown
// leaf types fall back to a compact marshal of that leaf, which
// underestimates indentation — the capped writer in
// marshalIndentCapped is the backstop for those (callers never
// pass one).
type indentSizeEstimator struct {
	cap      int64
	total    int64
	exceeded bool
}

func (e *indentSizeEstimator) add(n int64) {
	if e.exceeded {
		return
	}
	if n > e.cap-e.total {
		e.exceeded = true
		e.total = e.cap + 1
		return
	}
	e.total += n
}

// objectField is one struct field for indentSizeEstimator.object.
type indentObjectField struct {
	key string
	val any
}

func (e *indentSizeEstimator) object(depth int, fields []indentObjectField) error {
	if len(fields) == 0 {
		e.add(2)
		return nil
	}
	e.add(1)
	for i, f := range fields {
		if i > 0 {
			e.add(1)
		}
		e.add(1 + 2*int64(depth+1) + backupJSONEscapedStringLen(f.key) + 2)
		if err := e.value(f.val, depth+1); err != nil {
			return err
		}
		if e.exceeded {
			return nil
		}
	}
	e.add(2 + 2*int64(depth))
	return nil
}

func (e *indentSizeEstimator) value(v any, depth int) error {
	switch t := v.(type) {
	case nil:
		e.add(4)
	case bool:
		if t {
			e.add(4)
		} else {
			e.add(5)
		}
	case int:
		e.add(int64(len(strconv.Itoa(t))))
	case int64:
		e.add(int64(len(strconv.FormatInt(t, 10))))
	case uint32:
		e.add(int64(len(strconv.FormatUint(uint64(t), 10))))
	case uint8:
		e.add(int64(len(strconv.FormatUint(uint64(t), 10))))
	case string:
		e.add(backupJSONEscapedStringLen(t))
	case []string:
		if t == nil {
			e.add(4)
			break
		}
		if len(t) == 0 {
			e.add(2)
			break
		}
		e.add(1)
		for i, s := range t {
			if i > 0 {
				e.add(1)
			}
			e.add(1 + 2*int64(depth+1) + backupJSONEscapedStringLen(s))
			if e.exceeded {
				return nil
			}
		}
		e.add(2 + 2*int64(depth))
	case json.RawMessage:
		e.rawMessage(t, depth)
	case map[string]json.RawMessage:
		if t == nil {
			e.add(4)
			break
		}
		if len(t) == 0 {
			e.add(2)
			break
		}
		e.add(1)
		first := true
		for k, raw := range t {
			if !first {
				e.add(1)
			}
			first = false
			e.add(1 + 2*int64(depth+1) + backupJSONEscapedStringLen(k) + 2)
			e.rawMessage(raw, depth+1)
			if e.exceeded {
				return nil
			}
		}
		e.add(2 + 2*int64(depth))
	case map[string]drive.TokenRecord:
		if t == nil {
			e.add(4)
			break
		}
		if len(t) == 0 {
			e.add(2)
			break
		}
		e.add(1)
		first := true
		for k, rec := range t {
			if !first {
				e.add(1)
			}
			first = false
			e.add(1 + 2*int64(depth+1) + backupJSONEscapedStringLen(k) + 2)
			if err := e.value(rec, depth+1); err != nil {
				return err
			}
			if e.exceeded {
				return nil
			}
		}
		e.add(2 + 2*int64(depth))
	case drive.TokenRecord:
		// Mirrors drive.TokenRecord.MarshalJSON: the six known
		// fields always, plus Extra verbatim except exact known
		// keys (a case-variant shadow errors in the marshal;
		// counting it here only overestimates a value that is
		// refused either way).
		fields := []indentObjectField{
			{"token", t.Token},
			{"refresh_token", t.RefreshToken},
			{"token_uri", t.TokenURI},
			{"client_id", t.ClientID},
			{"client_secret", t.ClientSecret},
			{"scopes", t.Scopes},
		}
		for k, raw := range t.Extra {
			switch k {
			case "token", "refresh_token", "token_uri", "client_id", "client_secret", "scopes":
				continue
			}
			fields = append(fields, indentObjectField{k, raw})
		}
		return e.object(depth, fields)
	case *backupFile:
		if t == nil {
			e.add(4)
			break
		}
		return e.value(*t, depth)
	case backupFile:
		fields := []indentObjectField{
			{"version", t.Version},
			{"exported_at", t.ExportedAt},
			{"warning", t.Warning},
			{"config", t.Config},
			{"tokens", t.Tokens},
			{"service_accounts", t.ServiceAccounts},
		}
		if len(t.Warnings) > 0 {
			fields = append(fields, indentObjectField{"warnings", t.Warnings})
		}
		if t.StepUpPassword != "" {
			fields = append(fields, indentObjectField{"step_up_password", t.StepUpPassword})
		}
		if t.StepUpTOTP != "" {
			fields = append(fields, indentObjectField{"step_up_totp", t.StepUpTOTP})
		}
		return e.object(depth, fields)
	case *backupEnvelope:
		if t == nil {
			e.add(4)
			break
		}
		return e.value(*t, depth)
	case backupEnvelope:
		return e.object(depth, []indentObjectField{
			{"format", t.Format},
			{"version", t.Version},
			{"kdf", []indentObjectField{
				{"name", t.KDF.Name},
				{"time", t.KDF.Time},
				{"memory_kib", t.KDF.MemoryKiB},
				{"parallelism", t.KDF.Parallelism},
				{"salt", t.KDF.Salt},
			}},
			{"cipher", []indentObjectField{
				{"name", t.Cipher.Name},
				{"nonce", t.Cipher.Nonce},
			}},
			{"ciphertext", t.Ciphertext},
		})
	case []indentObjectField:
		return e.object(depth, t)
	default:
		data, err := json.Marshal(t)
		if err != nil {
			return err
		}
		e.add(int64(len(data)))
	}
	return nil
}

// rawMessage adds the exact indented size of raw rendered at
// the given depth, in one allocation-free byte scan that
// simulates encoding/json's compact-then-indent: whitespace
// outside strings is dropped, '<'/'>'/'&' and invalid UTF-8
// bytes inside strings expand to \uXXXX escapes, and every
// element/closing bracket gains a newline plus its indent run.
// Duplicate keys are counted as written (the marshal preserves
// them), unlike a decode-based estimate. Invalid JSON may be
// miscounted, which is harmless: the encoder then errors as it
// did before, and its compacting buffer stays proportional to
// the input.
func (e *indentSizeEstimator) rawMessage(raw json.RawMessage, depth int) {
	if raw == nil {
		e.add(4)
		return
	}
	containers := 0
	pendingOpen := false
	inString := false
	for i := 0; i < len(raw); i++ {
		if e.exceeded {
			return
		}
		c := raw[i]
		if inString {
			switch {
			case c == '\\':
				e.add(2)
				i++ // the escaped byte (hex digits of \uXXXX count singly after)
			case c == '"':
				e.add(1)
				inString = false
			case c == '<' || c == '>' || c == '&':
				e.add(6)
			case c < 0x80:
				e.add(1)
			default:
				r, size := utf8.DecodeRune(raw[i:])
				switch {
				case r == utf8.RuneError && size == 1:
					e.add(6)
				case r == '\u2028' || r == '\u2029':
					e.add(6)
					i += size - 1
				default:
					e.add(int64(size))
					i += size - 1
				}
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			continue
		}
		if pendingOpen {
			pendingOpen = false
			if c == '}' || c == ']' {
				// Empty container: "{}" / "[]" with no newline.
				e.add(1)
				containers--
				continue
			}
			e.add(1 + 2*int64(depth+containers))
		}
		switch c {
		case '{', '[':
			e.add(1)
			containers++
			pendingOpen = true
		case '}', ']':
			if containers > 0 {
				e.add(2 + 2*int64(depth+containers-1))
				containers--
			} else {
				e.add(1)
			}
		case ',':
			e.add(2 + 2*int64(depth+containers))
		case ':':
			e.add(2)
		case '"':
			e.add(1)
			inString = true
		default:
			e.add(1)
		}
	}
}

// backupJSONEscapedStringLen is the exact length of s as a JSON
// string literal under encoding/json's default (HTML-escaping)
// rules.
func backupJSONEscapedStringLen(s string) int64 {
	n := int64(2)
	for i := 0; i < len(s); {
		c := s[i]
		if c < 0x80 {
			switch {
			case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t':
				n += 2
			case c == '<' || c == '>' || c == '&' || c < 0x20:
				n += 6
			default:
				n++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			n += 6 // repaired to \ufffd
		} else if r == '\u2028' || r == '\u2029' {
			n += 6
		} else {
			n += int64(size)
		}
		i += size
	}
	return n
}

// Backup warning bounds, shared by the import validator and the
// export warning generator: export must never assemble a backup its
// own validator rejects (one warning per skipped credentials file
// used to self-reject the export once 32 non-service-account .json
// files sat in credentials/, or a single skipped filename pushed a
// warning past the length bound).
const (
	maxBackupWarnings     = 32
	maxBackupWarningBytes = 512
)

// capBackupWarning truncates a generated warning to
// maxBackupWarningBytes at a rune boundary, marking the cut.
func capBackupWarning(warning string) string {
	if len(warning) <= maxBackupWarningBytes {
		return warning
	}
	cut := maxBackupWarningBytes - len("…")
	for cut > 0 && !utf8.RuneStart(warning[cut]) {
		cut--
	}
	return warning[:cut] + "…"
}

// exportWarnings builds the warnings embedded in an exported
// backup: skipped non-service-account credentials files aggregate
// into ONE counted warning (names listed while they fit, the rest
// summarized) and env-locked settings into another, so the total
// is at most two warnings, each within the validator's bounds,
// however many files were skipped or however long their names are.
func exportWarnings(skipped, envLocked []string) []string {
	var warnings []string
	if len(skipped) > 0 {
		names := append([]string(nil), skipped...)
		sort.Strings(names)
		warning := fmt.Sprintf("%d credentials file(s) are not service accounts and are not included in the backup: ", len(names))
		for i, name := range names {
			sep := ""
			if i > 0 {
				sep = ", "
			}
			rest := ""
			if remaining := len(names) - i - 1; remaining > 0 {
				rest = fmt.Sprintf(", and %d more", remaining)
			}
			if len(warning)+len(sep)+len(name)+len(rest) > maxBackupWarningBytes {
				if i == 0 {
					// Even the first name does not fit whole:
					// include it truncated by capBackupWarning
					// below; the count up front stays exact.
					warning += name
				} else {
					warning += fmt.Sprintf(", and %d more", len(names)-i)
				}
				break
			}
			warning += sep + name
			if i == len(names)-1 {
				break
			}
		}
		warnings = append(warnings, capBackupWarning(warning))
	}
	if len(envLocked) > 0 {
		warnings = append(warnings, capBackupWarning(
			"settings overridden by environment variables are not captured with their effective values: "+
				strings.Join(envLocked, ", ")))
	}
	return warnings
}

// Top-level key defects readRawObject refuses, so the export
// handler can answer a clear 409 (the operator must fix the file)
// instead of a generic 500.
var (
	errDuplicateTopLevelKey         = errors.New("duplicate top-level key")
	errInvalidUTF8TopLevelKey       = errors.New("invalid UTF-8 top-level key")
	errUnpairedSurrogateTopLevelKey = errors.New("unpaired surrogate escape in top-level key")
)

// maxExportStateFileBytes bounds one config/token file read
// for export by stat before reading: the assembled backup is
// capped at maxBackupBytes, so a state file far beyond it can
// only be whitespace padding or a planted huge file the export
// must not slurp inside the locks.
const maxExportStateFileBytes = 16 << 20

// errStateFileTooLarge marks a stat-cap refusal naming the file.
var errStateFileTooLarge = errors.New("state file too large")

// errStateFileNotRegular marks a refusal naming a state path
// that is not a regular file (FIFO, device, directory, socket).
var errStateFileNotRegular = errors.New("state file not regular")

// trimStateFileSentinel strips the sentinel prefix from a
// readStateFileCapped refusal so handlers can show the
// actionable remainder.
func trimStateFileSentinel(err error) string {
	for _, sentinel := range []error{errStateFileTooLarge, errStateFileNotRegular} {
		if errors.Is(err, sentinel) {
			return strings.TrimPrefix(err.Error(), sentinel.Error()+": ")
		}
	}
	return err.Error()
}

// stateFileOpenFlags returns O_NONBLOCK for the shipped
// platforms (linux/amd64+arm64, darwin/arm64 — see
// scripts/build-release.sh) so opening a FIFO planted at a
// state path cannot block inside the config+token locks; the
// descriptor is then fstat-refused as non-regular. The flag
// value is spelled numerically because syscall.O_NONBLOCK does
// not exist on Windows, which this package still compiles for;
// there (and on unlisted Unix arches whose O_NONBLOCK value
// differs) the fstat check plus the capped read still bound
// the read, matching drive's saCandidateOpenFlags split.
func stateFileOpenFlags() int {
	switch runtime.GOOS {
	case "linux":
		switch runtime.GOARCH {
		case "amd64", "arm64", "386", "arm", "riscv64", "loong64", "ppc64", "ppc64le", "s390x":
			return 0o4000 // O_NONBLOCK on these Linux arches
		}
	case "darwin", "freebsd", "netbsd", "openbsd", "dragonfly":
		return 0x0004 // O_NONBLOCK on Darwin and the BSDs
	}
	return 0
}

// readStateFileCapped reads path refusing a non-regular file
// and (by fstat first, then on actual length) a regular file
// over maxBytes. The descriptor is checked rather than the
// path, so a symlink swap between check and read cannot
// smuggle a device in: a symlink to /dev/zero is refused
// before a byte is read instead of being slurped until memory
// runs out, a FIFO opens non-blocking and is refused instead
// of wedging the locks, and a symlink to a regular file still
// works. os.IsNotExist is preserved for a missing file.
func readStateFileCapped(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|stateFileOpenFlags(), 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file (%s); replace it with a regular file and try again", errStateFileNotRegular, filepath.Base(path), info.Mode().Type())
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %q is %d bytes, over the %d-byte limit for a backup snapshot; shrink or restore %s and try again", errStateFileTooLarge, filepath.Base(path), info.Size(), maxBytes, filepath.Base(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %q grew past %d bytes while being read; shrink or restore %s and try again", errStateFileTooLarge, filepath.Base(path), maxBytes, filepath.Base(path))
	}
	return data, nil
}

// readRawObject reads a config/token store as a raw top-level
// object for backup export. Before decoding into a map it checks
// the raw bytes for top-level keys a map decode would silently
// lose or rename (see checkRawObjectTopLevelKeys): unmarshaling
// first would already have collapsed them, and no later check on
// the decoded map could tell anything was dropped.
func readRawObject(path string) (map[string]json.RawMessage, error) {
	data, err := readStateFileCapped(path, maxExportStateFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]json.RawMessage{}, nil
		}
		return nil, err
	}
	if err := checkRawObjectTopLevelKeys(data, filepath.Base(path)); err != nil {
		return nil, err
	}
	out := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("%s is corrupt: %w", filepath.Base(path), err)
	}
	if out == nil {
		return nil, fmt.Errorf("%s is corrupt: top level is not an object", filepath.Base(path))
	}
	return out, nil
}

// checkRawObjectTopLevelKeys streams the raw file bytes with a
// JSON decoder and refuses top-level keys that decoding into a
// map would collapse or rename:
//
//   - duplicate keys, including keys that differ only in invalid
//     UTF-8 bytes ("extra\xff" / "extra\xfe") or in unpaired
//     surrogate escapes ("\ud800" / "\udc00"): the decoder
//     repairs both defects to U+FFFD, so both keys decode to the
//     same string and a map keeps only the last value — one
//     config/token entry silently dropped from the backup while
//     the surviving set still validates;
//   - a single key that is not valid UTF-8, or that carries an
//     unpaired surrogate escape: decoding repairs it to U+FFFD,
//     so the backup would restore the entry under a different
//     name than it has on disk.
//
// Only the top level is checked: nested values travel as
// json.RawMessage, byte-for-byte, so nested keys are preserved
// exactly. A literal U+FFFD key (valid UTF-8, or the \ufffd
// escape) is fine unless another key also decodes to it. Syntax
// errors and a non-object top level are left for the caller's
// unmarshal to report as corrupt, exactly as before.
func checkRawObjectTopLevelKeys(data []byte, base string) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	first, err := dec.Token()
	if err != nil {
		return nil
	}
	if delim, ok := first.(json.Delim); !ok || delim != '{' {
		return nil
	}
	seen := map[string]bool{}
	// duplicateFound is a separate flag, not duplicateKey != "":
	// the empty string is a legitimate top-level key, and a
	// duplicated "" must be reported like any other duplicate
	// instead of slipping past a sentinel check on the key value.
	duplicateFound := false
	duplicateKey := ""
	var invalidKey []byte
	var surrogateKey []byte
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return nil
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil
		}
		// The decoder has already repaired any invalid UTF-8 or
		// unpaired surrogate escape in the key to U+FFFD, so
		// inspect the raw token bytes (InputOffset is the end of
		// the key token) to tell a repaired key from a literal
		// U+FFFD. The surrogate defect is pure ASCII in the raw
		// bytes, so UTF-8 validity alone cannot see it — the
		// escapes themselves must be scanned.
		if raw := rawJSONStringToken(data, dec.InputOffset()); raw != nil {
			if !utf8.Valid(raw) && invalidKey == nil {
				invalidKey = append([]byte(nil), raw...)
			}
			if surrogateKey == nil && hasUnpairedSurrogateEscape(raw) {
				surrogateKey = append([]byte(nil), raw...)
			}
		}
		if seen[key] && !duplicateFound {
			duplicateFound = true
			duplicateKey = key
		}
		seen[key] = true
		if err := skipJSONValue(dec); err != nil {
			return nil
		}
	}
	// A collapsing pair is reported as the duplicate it is (the
	// entry-dropping defect), even though its keys are also
	// individually invalid UTF-8 or unpaired-surrogate escapes;
	// a lone such key is reported as the rename it would suffer.
	if duplicateFound {
		return fmt.Errorf("%w: %s has more than one top-level key that decodes to %q; duplicate keys — or keys differing only in invalid UTF-8 bytes or unpaired surrogate escapes, which JSON decoding repairs to U+FFFD — collapse into a single entry, so exporting would silently drop one of them — remove or rename the duplicate key in %s and export again",
			errDuplicateTopLevelKey, base, duplicateKey, base)
	}
	if invalidKey != nil {
		return fmt.Errorf("%w: %s top-level key %q is not valid UTF-8; JSON decoding would repair it to U+FFFD and the backup would restore the entry under a different name — rename the key in %s to a valid UTF-8 name and export again",
			errInvalidUTF8TopLevelKey, base, string(invalidKey), base)
	}
	if surrogateKey != nil {
		return fmt.Errorf("%w: %s top-level key %s contains an unpaired surrogate escape; JSON decoding would repair it to U+FFFD and the backup would restore the entry under a different name — rename the key in %s to a name without unpaired surrogate escapes and export again",
			errUnpairedSurrogateTopLevelKey, base, string(surrogateKey), base)
	}
	return nil
}

// hasUnpairedSurrogateEscape reports whether the raw JSON string
// token (quotes included) contains a \\uXXXX escape in the
// surrogate range that is not half of a well-formed pair: a high
// surrogate (D800-DBFF) not immediately followed by a low
// surrogate escape (DC00-DFFF), or a low surrogate with no
// preceding high one. Go's JSON decoder repairs each unpaired
// surrogate to U+FFFD, renaming the key (and collapsing it with
// any other key that also decodes to U+FFFD). A paired escape
// (e.g. \\ud83d\\ude00) decodes to its astral character and
// is fine, as is an escaped backslash before a literal "ud800"
// ("\\\\ud800" in the raw bytes), which is not an escape at
// all — the scan consumes each escape as a unit, so only real
// \\u escapes are examined. The decoder has already accepted
// the token, so every \\u escape carries four hex digits.
func hasUnpairedSurrogateEscape(raw []byte) bool {
	hex4 := func(at int) (int, bool) {
		if at+4 > len(raw) {
			return 0, false
		}
		value := 0
		for _, c := range raw[at : at+4] {
			value <<= 4
			switch {
			case '0' <= c && c <= '9':
				value += int(c - '0')
			case 'a' <= c && c <= 'f':
				value += int(c-'a') + 10
			case 'A' <= c && c <= 'F':
				value += int(c-'A') + 10
			default:
				return 0, false
			}
		}
		return value, true
	}
	for i := 0; i < len(raw); {
		if raw[i] != '\\' || i+1 >= len(raw) {
			i++
			continue
		}
		if raw[i+1] != 'u' {
			// Any other escape (\\", \\\\, \\n, ...) is
			// consumed whole so its second byte is never
			// mistaken for the start of a \\u escape.
			i += 2
			continue
		}
		code, ok := hex4(i + 2)
		if !ok {
			i += 2
			continue
		}
		switch {
		case 0xD800 <= code && code <= 0xDBFF:
			// High surrogate: only an immediately following
			// low-surrogate escape pairs with it.
			if i+12 <= len(raw) && raw[i+6] == '\\' && raw[i+7] == 'u' {
				if low, ok := hex4(i + 8); ok && 0xDC00 <= low && low <= 0xDFFF {
					i += 12
					continue
				}
			}
			return true
		case 0xDC00 <= code && code <= 0xDFFF:
			return true
		default:
			i += 6
		}
	}
	return false
}

// rawJSONStringToken returns the raw bytes of the JSON string
// token ending at offset end (just past its closing quote), or
// nil if they cannot be located. The opening quote is found by
// scanning backwards for an unescaped quote; escape backslashes
// are ASCII and can never appear inside a multi-byte UTF-8
// sequence, so the parity count is reliable even when the string
// carries invalid UTF-8 bytes.
func rawJSONStringToken(data []byte, end int64) []byte {
	if end < 2 || end > int64(len(data)) || data[end-1] != '"' {
		return nil
	}
	for i := end - 2; i >= 0; i-- {
		if data[i] != '"' {
			continue
		}
		backslashes := int64(0)
		for j := i - 1; j >= 0 && data[j] == '\\'; j-- {
			backslashes++
		}
		if backslashes%2 == 0 {
			return data[i:end]
		}
	}
	return nil
}

// skipJSONValue consumes one JSON value from the decoder,
// tracking nesting for objects and arrays.
func skipJSONValue(dec *json.Decoder) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	return skipJSONValueRest(dec, token)
}

// skipJSONValueRest consumes the remainder of a JSON value whose
// first token has already been read.
func skipJSONValueRest(dec *json.Decoder, token json.Token) error {
	delim, ok := token.(json.Delim)
	if !ok || (delim != '{' && delim != '[') {
		return nil
	}
	depth := 1
	for depth > 0 {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

// backupTopLevelFields are backupFile's exact JSON field names,
// for the round 23 case-variant check in checkBackupRawKeys.
var backupTopLevelFields = []string{
	"version", "exported_at", "warning", "config", "tokens",
	"service_accounts", "warnings", "step_up_password", "step_up_totp",
}

// Known field names one level below the top, for the round 24
// fold-variant check in checkBackupRawKeys. Only a non-exact
// fold of one of these is refused at that level; a genuinely
// unknown key is preserved verbatim by design (config unknown
// keys, token-record Extra, service-account extras) and stays
// allowed, including two unknown keys differing only in case.
var (
	// backupConfigFields are the oauth_config.json keys the
	// config loader reads and validateBackup checks
	// (backupStringKeys plus the boolean/integer/denylist keys).
	backupConfigFields = []string{
		"secret_key", "token_encryption_key", "client_id",
		"client_secret", "redirect_uri", "admin_password_hash",
		"admin_username", "totp_secret", "root_folder_id",
		"primary_download_account", "backend_url", "auth_url",
		"admin_domain_only", "account_storage_cap_bytes", "must_change_password",
		"session_version", "totp_last_counter", "revoked_jtis",
	}
	// backupTokenRecordFields are drive.TokenRecord's JSON tags.
	backupTokenRecordFields = []string{
		"token", "refresh_token", "token_uri", "client_id",
		"client_secret", "scopes",
	}
	// backupServiceAccountFields are the standard Google
	// service-account credential fields.
	backupServiceAccountFields = []string{
		"type", "project_id", "private_key_id", "private_key",
		"client_email", "client_id", "auth_uri", "token_uri",
		"auth_provider_x509_cert_url", "client_x509_cert_url",
		"universe_domain", "quota_project_id",
	}
)

// foldBackupTopLevelKey ASCII-folds a top-level key for
// duplicate detection: two keys that differ only in ASCII
// letter case fold equal. Non-ASCII bytes pass through, so
// distinct UTF-8/invalid-UTF-8 keys stay distinct here (the
// exact-duplicate and rename checks cover those); a non-ASCII
// spelling that encoding/json would still fold onto a known
// field (e.g. "ſervice_accounts") is caught by the
// strings.EqualFold known-field check instead.
func foldBackupTopLevelKey(key string) string {
	folded := []byte(key)
	for i, c := range folded {
		if c >= 'A' && c <= 'Z' {
			folded[i] = c + ('a' - 'A')
		}
	}
	return string(folded)
}

// checkBackupRawKeys streams the raw backup bytes BEFORE the
// import Decode and refuses object keys that decoding into
// backupFile (a struct of maps) would silently collapse or
// rename — the import-side mirror of the export check in
// checkRawObjectTopLevelKeys:
//
//   - duplicate keys, including spellings that only decode to
//     the same key (an escaped "c\u006fnfig" vs "config", keys
//     differing only in invalid UTF-8 bytes, or unpaired
//     surrogate escapes repaired to U+FFFD): the map/struct
//     decode keeps only the last value, so one config entry,
//     token record, service account — or a whole top-level
//     "config"/"tokens"/"service_accounts" object — was dropped
//     while the surviving set still validated and imported;
//   - top-level keys differing only in letter case
//     (round 23): struct field matching is case-insensitive,
//     so {"config":..., "Config":...} passed the exact-spelling
//     duplicate check and Decode kept only the last object.
//     Any two top-level keys that fold equal are refused, and
//     a lone non-exact spelling of a known field ("Config"
//     alone, which Decode would silently accept as "config")
//     is refused too — export writes the exact names, so no
//     real backup needs the variant;
//   - duplicate or case-variant secret keys inside the config
//     object, a token record or a service-account credential
//     (round 24): those values travel as json.RawMessage and
//     are installed verbatim, while validation struct-decodes
//     them case-insensitively, keeping only the last fold-equal
//     key. {"Refresh_Token":"<plaintext>",
//     "refresh_token":"enc:v1:<valid>"} — or the exact duplicate
//     plaintext-first — therefore validated as encrypted, was
//     installed as written, and TokenRecord's Extra preservation
//     kept the plaintext variant through every rewrite and
//     re-export; likewise "token"/"client_secret" in a record,
//     a "Client_Secret" shadow preserved as an unknown config
//     key, and duplicate/fold-variant service-account fields.
//     Exact duplicates and any non-exact fold (strings.EqualFold,
//     including non-ASCII folds like "refreſh_token") of a known
//     field for that object level are refused. Genuinely unknown
//     keys stay allowed at every level: they are preserved by
//     design for forward compatibility, and only a shadow of a
//     known field can hide a secret from the plaintext check.
//     The map levels between (config keys, token account keys,
//     service-account filenames) keep their case-sensitive
//     meaning and are not folded;
//   - a single key that is not valid UTF-8 or carries an
//     unpaired surrogate escape: decoding repairs it to U+FFFD,
//     importing the entry under a different name than the file
//     carries;
//   - duplicate or renamed keys inside the config's
//     "revoked_jtis" denylist (round 25): it is the one nested
//     config value validation and the config loader decode into
//     a map, so {"<jti>":<future>,"<jti>":0} kept only the
//     expired entry and the revocation silently stopped
//     applying, and an unpaired-surrogate jti was renamed to
//     U+FFFD and never matched a session. JTI keys are
//     case-sensitive, so no fold check applies there.
//
// The top level, the keys of the "config", "tokens" and
// "service_accounts" objects, the keys inside each token
// record and service-account credential object, and the jti
// keys inside "revoked_jtis" are checked — and so is EVERY
// nested object/array below them, including unknown config
// values: an unknown nested value is preserved as
// json.RawMessage on import, but the config loader/persist
// path decodes it into a map (unknown keys round-trip through
// persistLocked), where a duplicate or U+FFFD-renamed nested
// key would collapse/rename on the first settings save after
// the restore. Refusing at the backup boundary keeps the
// installed bytes exactly the bytes that were validated.
// A literal U+FFFD key, a
// well-formed surrogate pair and an escaped backslash before a
// literal "ud800" are fine. Syntax errors and wrong shapes (a
// non-object top level, a non-object "config", ...) are left for
// the caller's Decode/validator to report, exactly as before:
// the checker returns nil for them and never masks the clearer
// error. Only key names appear in refusals, never values.
//
// The same checker guards export (validateExportRoundTrip runs
// it on the exact bytes about to be downloaded), where the
// defect lives in a stored file, not in a backup file that does
// not exist yet (round 25): the export wording names the stored
// file to fix (oauth_config.json, oauth_tokens.json, or the
// service-account file) and says to export again, while the
// import wording keeps pointing at the backup file.
func checkBackupRawKeys(data []byte) error {
	return checkBackupRawKeysDirection(data, false)
}

// checkExportBackupRawKeys is checkBackupRawKeys with export
// wording, for the round-trip check on marshaled export bytes.
func checkExportBackupRawKeys(data []byte) error {
	return checkBackupRawKeysDirection(data, true)
}

func checkBackupRawKeysDirection(data []byte, export bool) error {
	// Direction wording (round 25): import refusals tell the
	// operator to fix the backup file and import again; export
	// refusals name the stored file the defect was read from
	// (source, per object level) and say to export again. The
	// import strings are unchanged from before the split.
	fixIn := func(source string) string {
		if export {
			return source
		}
		return "the backup file"
	}
	again, dropping, renameClause, loneFoldClause := "import", "importing",
		"import the entry under a different name", "would import it as"
	if export {
		again, dropping, renameClause, loneFoldClause = "export", "exporting",
			"the backup would restore the entry under a different name", "would be read as"
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	first, err := dec.Token()
	if err != nil {
		return nil
	}
	if delim, ok := first.(json.Delim); !ok || delim != '{' {
		return nil
	}
	// readKey consumes one object key, checking it against the
	// keys already seen in that object. ok is false on a syntax
	// error (the caller then abandons the check and lets Decode
	// report the file as invalid JSON); a non-nil defect is a
	// refusal, with duplicate marking the entry-dropping kind.
	// Rename defects (invalid UTF-8 / unpaired surrogate) are
	// deferred until the scan completes so a collapsing pair is
	// reported as the
	// duplicate it is (the entry-dropping defect), even though
	// its keys are also individually invalid UTF-8 or unpaired
	// surrogate escapes; a lone such key is reported as the
	// rename it would suffer. The decoder has already repaired
	// both defects to U+FFFD in the decoded key, so the raw
	// token bytes are inspected to tell a repaired key from a
	// literal U+FFFD (see checkRawObjectTopLevelKeys).
	readKey := func(seen map[string]bool, location, source string) (key string, defect error, duplicate, ok bool) {
		keyToken, err := dec.Token()
		if err != nil {
			return "", nil, false, false
		}
		key, isString := keyToken.(string)
		if !isString {
			return "", nil, false, false
		}
		if seen[key] {
			return key, fmt.Errorf("backup %s key %q is duplicated; duplicate keys — or keys differing only in invalid UTF-8 bytes or unpaired surrogate escapes, which JSON decoding repairs to U+FFFD — collapse into a single entry, so %s would silently drop one of them — remove or rename the duplicate key in %s and %s again", location, key, dropping, fixIn(source), again), true, true
		}
		seen[key] = true
		if raw := rawJSONStringToken(data, dec.InputOffset()); raw != nil {
			if !utf8.Valid(raw) {
				return key, fmt.Errorf("backup %s key %q is not valid UTF-8; JSON decoding would repair it to U+FFFD and %s — rename the key in %s to a valid UTF-8 name and %s again", location, string(raw), renameClause, fixIn(source), again), false, true
			}
			if hasUnpairedSurrogateEscape(raw) {
				return key, fmt.Errorf("backup %s key %s contains an unpaired surrogate escape; JSON decoding would repair it to U+FFFD and %s — rename the key in %s to a name without unpaired surrogate escapes and %s again", location, string(raw), renameClause, fixIn(source), again), false, true
			}
		}
		return key, nil, false, true
	}
	var renameDefect error
	noteDefect := func(defect error, duplicate bool) error {
		if duplicate {
			return defect
		}
		if defect != nil && renameDefect == nil {
			renameDefect = defect
		}
		return nil
	}
	// checkFoldVariant notes a deferred refusal (round 24) when
	// key is a non-exact fold of a known field at this object
	// level: validation struct-decodes the object
	// case-insensitively and keeps only the last fold-equal
	// value, while the variant key itself is preserved verbatim
	// as an unknown key on install — so a plaintext secret under
	// it bypasses the encrypted-secret check and survives
	// rewrites and re-exports. Deferred like a rename defect, so
	// an exact duplicate pair is reported as the duplicate it is.
	// A genuinely unknown key (no fold match) is preserved by
	// design and is not noted.
	checkFoldVariant := func(key, location, noun, source string, known []string) {
		for _, field := range known {
			if key != field && strings.EqualFold(key, field) {
				noteDefect(fmt.Errorf("backup %s key %q is not the exact %s field name %q; a case-variant key shadows the real %q entry — validation decoding matches field names case-insensitively and keeps only the last fold-equal value, while the variant is preserved verbatim as an unknown key, so a plaintext secret under it would bypass the encrypted-secret check and survive rewrites and re-exports — rename the key in %s to the exact field name %q (or remove it) and %s again", location, key, noun, field, field, fixIn(source), field, again), false)
				return
			}
		}
	}
	// scanAnyValue consumes one arbitrary JSON value, checking
	// every object key at every depth for duplicates/renames
	// (no fold check: nested unknown keys are case-sensitive).
	// This is what makes the scan recursive for ALL config
	// values — unknown nested objects/arrays included — and for
	// nested token-record / service-account extras. Depth is
	// capped so a pathological backup cannot exhaust the stack;
	// real configs nest a handful of levels.
	const maxScanDepth = 256
	var scanAnyValue func(location, source string, depth int) (error, bool)
	scanAnyValue = func(location, source string, depth int) (error, bool) {
		if depth > maxScanDepth {
			return fmt.Errorf("backup %s is nested too deeply (over %d levels) — flatten it in %s and %s again", location, maxScanDepth, fixIn(source), again), true
		}
		token, err := dec.Token()
		if err != nil {
			return nil, false
		}
		delim, isDelim := token.(json.Delim)
		if !isDelim {
			return nil, true // scalar
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				_, defect, duplicate, ok := readKey(seen, location, source)
				if !ok {
					return nil, false
				}
				if err := noteDefect(defect, duplicate); err != nil {
					return err, true
				}
				if err, ok := scanAnyValue(location, source, depth+1); err != nil || !ok {
					return err, ok
				}
			}
			if _, err := dec.Token(); err != nil { // closing '}'
				return nil, false
			}
			return nil, true
		case '[':
			for dec.More() {
				if err, ok := scanAnyValue(location, source, depth+1); err != nil || !ok {
					return err, ok
				}
			}
			if _, err := dec.Token(); err != nil { // closing ']'
				return nil, false
			}
			return nil, true
		default:
			return nil, false
		}
	}
	// scanObjectValue consumes one value that should be an
	// object (the config object, the tokens/service_accounts
	// maps, one token record, one service-account credential),
	// checking its keys for duplicates/renames and, when known
	// is non-nil, fold-variants of the known fields. Each value
	// is consumed by consumeValue when given (to descend into
	// token records / credentials), else scanned recursively
	// with scanAnyValue. A non-object value is a shape error
	// for Decode/validation, not a key defect — but it is still
	// scanned recursively so a duplicate hiding in a wrongly
	// shaped value is refused here rather than collapsed by a
	// later decode. The returned error is an immediate
	// duplicate refusal; ok is false on a syntax error,
	// abandoning the check so Decode reports the file as
	// invalid JSON, exactly as before.
	// source names the stored file this level was read from,
	// for the export wording; import wording ignores it.
	var scanObjectValue func(location, noun string, known []string, source string, consumeValue func(key string) (error, bool)) (error, bool)
	scanObjectValue = func(location, noun string, known []string, source string, consumeValue func(key string) (error, bool)) (error, bool) {
		valueToken, err := dec.Token()
		if err != nil {
			return nil, false
		}
		if delim, isDelim := valueToken.(json.Delim); !isDelim || delim != '{' {
			// Wrong shape: re-scan from the first token is not
			// possible, so consume the rest with the generic
			// skipper; Decode/validation reports the shape.
			if err := skipJSONValueRest(dec, valueToken); err != nil {
				return nil, false
			}
			return nil, true
		}
		seen := map[string]bool{}
		for dec.More() {
			key, defect, duplicate, ok := readKey(seen, location, source)
			if !ok {
				return nil, false
			}
			if err := noteDefect(defect, duplicate); err != nil {
				return err, true
			}
			if known != nil {
				checkFoldVariant(key, location, noun, source, known)
			}
			if consumeValue != nil {
				if err, ok := consumeValue(key); err != nil || !ok {
					return err, ok
				}
			} else if err, ok := scanAnyValue(location, source, 1); err != nil || !ok {
				return err, ok
			}
		}
		if _, err := dec.Token(); err != nil { // closing '}'
			return nil, false
		}
		return nil, true
	}
	seenTop := map[string]bool{}
	seenTopFolded := map[string]string{}
	for dec.More() {
		key, defect, duplicate, ok := readKey(seenTop, "top-level", "the stored configuration")
		if !ok {
			return nil
		}
		if err := noteDefect(defect, duplicate); err != nil {
			return err
		}
		// Case-variant top-level keys (round 23): struct field
		// matching is case-insensitive, so two keys folding
		// equal collapse in Decode exactly like exact
		// duplicates — refuse immediately, like them. A lone
		// non-exact spelling of a known field is deferred like
		// a rename defect, so a collapsing pair is reported as
		// the duplicate it is.
		foldedKey := foldBackupTopLevelKey(key)
		if earlier, folded := seenTopFolded[foldedKey]; folded {
			return fmt.Errorf("backup top-level key %q differs only in letter case from the earlier top-level key %q; JSON decoding matches backup field names case-insensitively, so the two collapse into a single field and %s would silently drop one of them — remove or rename the duplicate key in %s and %s again", key, earlier, dropping, fixIn("the stored configuration"), again)
		}
		seenTopFolded[foldedKey] = key
		for _, field := range backupTopLevelFields {
			if key != field && strings.EqualFold(key, field) {
				noteDefect(fmt.Errorf("backup top-level key %q is not the exact backup field name %q; JSON decoding matches field names case-insensitively and %s %q — rename the key in %s to the exact field name %q and %s again", key, field, loneFoldClause, field, fixIn("the stored configuration"), field, again), false)
				break
			}
		}
		switch key {
		case "config":
			// The config object decodes into a map, so its keys
			// collapse/rename exactly like top-level keys, and a
			// fold-variant of a known config key is preserved as
			// an unknown key shadowing the real entry (round 24).
			// "revoked_jtis" is descended into (round 25): its
			// jti keys decode into the denylist map, so a
			// duplicate or U+FFFD-renamed jti silently drops a
			// revocation. known is nil there — jti keys are
			// case-sensitive, so no fold check. Every other
			// config value — known or unknown, object or array —
			// is scanned recursively: unknown nested values
			// round-trip through the config persist map decode,
			// where nested duplicates would collapse.
			if err, ok := scanObjectValue(`"config" object`, "config", backupConfigFields, "oauth_config.json",
				func(configKey string) (error, bool) {
					if configKey == "revoked_jtis" {
						return scanObjectValue(`"revoked_jtis" object`, "", nil, "oauth_config.json", nil)
					}
					return scanAnyValue(fmt.Sprintf(`"config" value %q`, configKey), "oauth_config.json", 1)
				}); err != nil {
				return err
			} else if !ok {
				return nil
			}
		case "tokens":
			// Account keys decode into a map (case-sensitive,
			// not folded); descend into each record object,
			// whose known fields a duplicate or fold-variant
			// key can shadow (round 24).
			if err, ok := scanObjectValue(`"tokens" object`, "", nil, "oauth_tokens.json",
				func(email string) (error, bool) {
					return scanObjectValue(fmt.Sprintf("token record for %q", email),
						"token record", backupTokenRecordFields, "oauth_tokens.json", nil)
				}); err != nil {
				return err
			} else if !ok {
				return nil
			}
		case "service_accounts":
			// Filenames decode into a map (case-sensitive here;
			// folded filename collisions are the validator's);
			// descend into each credential object (round 24).
			if err, ok := scanObjectValue(`"service_accounts" object`, "", nil, "the credentials directory",
				func(name string) (error, bool) {
					return scanObjectValue(fmt.Sprintf("service account %q", name),
						"service account", backupServiceAccountFields,
						fmt.Sprintf("the service account file %q", name), nil)
				}); err != nil {
				return err
			} else if !ok {
				return nil
			}
		default:
			if err, ok := scanAnyValue(fmt.Sprintf("top-level value %q", key), "the stored configuration", 1); err != nil {
				return err
			} else if !ok {
				return nil
			}
		}
	}
	return renameDefect
}

// writeFileAtomic writes via os.CreateTemp in the same directory,
// fsyncs, renames, and fsyncs the directory. 0600 throughout.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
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
	// Propagate directory-fsync failures: without it the rename
	// may not survive a crash, and reporting success would claim
	// a durable write that is not (same rule as config's atomic
	// writer).
	if err := syncBackupDir(dir); err != nil {
		return fmt.Errorf("fsyncing directory %s after writing %s: %w", dir, filepath.Base(path), err)
	}
	return nil
}

// syncBackupDir fsyncs a directory so a rename/removal inside
// it is crash-durable. Windows has no directory fsync; the
// rename/removal itself is the best available there (same rule
// as config's syncDir).
func syncBackupDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}

// removeAndSyncDir removes path and fsyncs its parent directory
// so the removal is crash-durable (config.RemoveAndSyncDir):
// import/rollback deletions of secret-bearing files must not be
// resurrected by a crash.
func removeAndSyncDir(path string) error {
	return config.RemoveAndSyncDir(path)
}

// writeBackup500 logs the detailed error server-side and answers
// a generic 500: filesystem paths and OS error strings are
// operator diagnostics for the log, not client response content.
func writeBackup500(w http.ResponseWriter, op string, err error) {
	log.Printf("backup: %s: %s", op, logErrStatus(err))
	writeErr(w, http.StatusInternalServerError, "Backup operation failed. Check the server log for details.")
}

// isServiceAccountJSON reports whether raw JSON is a service-account
// credential file (the pool's load criterion).
func isServiceAccountJSON(data []byte) bool {
	var probe struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(data, &probe) == nil && probe.Type == "service_account"
}

// Aggregate service-account snapshot bounds. The per-file
// candidate reader caps one file at 1 MiB, but nothing bounded
// the SET: a credentials directory planted with a thousand
// 1 MiB .json candidates made export/import read ~1 GiB into
// memory inside the config+token locks. The caps are judged
// from stat BEFORE any file is read (count + total bytes), and
// again on actual bytes read (a file can grow between stat and
// read). They sit far above any restorable set (backup
// validation allows 100 service accounts of 64 KiB) while
// bounding the snapshot to tens of MiB.
const (
	maxServiceAccountCandidates     = 1024
	maxServiceAccountAggregateBytes = 32 << 20
	// Collision probing reads only entries folded-matching the
	// incoming set (<=100 names); its aggregate is tighter.
	maxServiceAccountCollisionEntries = 256
	maxServiceAccountCollisionBytes   = 16 << 20
)

// errServiceAccountAggregateTooLarge marks a predictable
// aggregate-cap refusal, so export/import answer 409 with the
// actionable message instead of a generic 500.
var errServiceAccountAggregateTooLarge = errors.New("service account aggregate too large")

// readServiceAccounts snapshots credentials service-account
// candidate files (the shared folded definition, see
// drive.IsServiceAccountCandidateFilename) by filename.
// Non-service-account candidate files are reported in
// skipped so export can warn instead of silently omitting them.
// Candidates are read through the bounded shared reader: a FIFO,
// device or huge .json errors the backup instead of blocking it or
// exhausting memory (and is never silently omitted either). The
// candidate set as a whole is stat-capped first (see
// maxServiceAccountCandidates / maxServiceAccountAggregateBytes).
func readServiceAccounts(dir string) (files map[string][]byte, skipped []string, err error) {
	files = map[string][]byte{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return files, nil, nil
		}
		return nil, nil, err
	}
	var candidates []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !drive.IsServiceAccountCandidateFilename(name) {
			continue
		}
		candidates = append(candidates, name)
	}
	if len(candidates) > maxServiceAccountCandidates {
		return nil, nil, fmt.Errorf("%w: the credentials directory holds %d service-account candidate .json files, over the %d-file snapshot limit; remove the extra .json files from the credentials directory and try again", errServiceAccountAggregateTooLarge, len(candidates), maxServiceAccountCandidates)
	}
	// Stat pass before reading anything: total regular-file
	// bytes (following symlinks, as the reader does). A
	// non-regular candidate (FIFO/device) contributes no size
	// here; the read loop refuses it via the bounded reader.
	var totalBytes int64
	for _, name := range candidates {
		info, serr := os.Stat(filepath.Join(dir, name))
		if serr != nil {
			return nil, nil, serr
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > maxServiceAccountAggregateBytes-totalBytes {
			return nil, nil, fmt.Errorf("%w: service-account candidate files in the credentials directory total over %d bytes (file %q pushes the snapshot past the limit); remove or shrink oversized .json files in the credentials directory and try again", errServiceAccountAggregateTooLarge, maxServiceAccountAggregateBytes, name)
		}
		totalBytes += info.Size()
	}
	var readBytes int64
	for _, name := range candidates {
		data, rerr := drive.ReadServiceAccountCandidate(filepath.Join(dir, name))
		if rerr != nil {
			return nil, nil, rerr
		}
		readBytes += int64(len(data))
		if readBytes > maxServiceAccountAggregateBytes {
			return nil, nil, fmt.Errorf("%w: service-account candidate files grew past %d bytes while being read (file %q); remove or shrink oversized .json files in the credentials directory and try again", errServiceAccountAggregateTooLarge, maxServiceAccountAggregateBytes, name)
		}
		if !isServiceAccountJSON(data) {
			skipped = append(skipped, name)
			continue
		}
		files[name] = data
	}
	return files, skipped, nil
}

// foldServiceAccountFilename is the comparison form for
// service-account filenames (NFC + full Unicode case folding);
// the definition lives in drive so every scanner and comparison
// shares it — see drive.FoldServiceAccountFilename.
func foldServiceAccountFilename(name string) string {
	return drive.FoldServiceAccountFilename(name)
}

// validateExportCredentialFilenames rejects credentials filenames
// that are not valid UTF-8 before a backup is assembled. A Linux
// filename may carry arbitrary bytes, but a backup is JSON: Go's
// encoder silently rewrites every invalid byte in a map key or
// warning string to U+FFFD. A service account would then restore
// under a different name than it had, two accounts whose names
// differ only in invalid bytes ("sa-\xff.json" / "sa-\xfe.json")
// would marshal to duplicate keys and collapse into one on import
// — an account silently dropped — and a skipped file's warning
// would name a file that does not exist. Refusing the export with
// the offending name (%q escapes the invalid bytes, so the operator
// can identify the exact file) and a rename instruction is the
// only lossless option; the names cannot be represented in JSON.
// It also rejects service-account filenames that differ only in
// letter case (full Unicode case folding) or Unicode
// normalization (NFC vs NFD): they coexist on Linux, but
// restoring the backup on a case- or
// normalization-insensitive filesystem would install one over
// the other and silently drop an account, so the pair is refused
// here (and again by the import validator) with a rename
// instruction instead of producing an unrestorable-in-full backup.
// It likewise rejects a service account whose ".json" suffix is a
// non-ASCII variant ("sa.j\u017fon"): the folded scanner finds
// it, so it is refused here with a rename instruction instead of
// being silently omitted from the backup (the old ToLower suffix
// check never saw it) or exported under a look-alike suffix the
// import validator now rejects.
func validateExportCredentialFilenames(saFiles map[string][]byte, skipped []string) error {
	names := make([]string, 0, len(saFiles))
	for name := range saFiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !utf8.ValidString(name) {
			return fmt.Errorf("service account filename %q is not valid UTF-8 and cannot be represented in a JSON backup; rename the file in the credentials directory to a UTF-8 name and export again", name)
		}
		if !drive.HasASCIIJSONSuffix(name) {
			return fmt.Errorf("service account filename %q does not end in an ASCII .json suffix (a non-ASCII variant such as .j\u017fon folds to the same slot as .json but is not the canonical suffix); rename the file in the credentials directory to end in .json and export again", name)
		}
	}
	seenFolded := map[string]string{}
	for _, name := range names {
		folded := foldServiceAccountFilename(name)
		if prev, dup := seenFolded[folded]; dup {
			return fmt.Errorf("service account filenames %q and %q differ only in letter case or Unicode normalization and would collide on a case- or normalization-insensitive filesystem; rename one of the files in the credentials directory and export again", prev, name)
		}
		seenFolded[folded] = name
	}
	skippedNames := append([]string(nil), skipped...)
	sort.Strings(skippedNames)
	for _, name := range skippedNames {
		if !utf8.ValidString(name) {
			return fmt.Errorf("credentials filename %q is not valid UTF-8 and cannot be named in a JSON backup warning; rename or remove the file in the credentials directory and export again", name)
		}
	}
	return nil
}

// validateExportRoundTrip validates the exact bytes about to be
// downloaded, not just the in-memory backup: the marshaled data is
// unmarshaled and run through the import validator, and the key
// sets and warnings must survive the round trip unchanged. This is
// the backstop for any encoding loss the filename pre-check does
// not cover — JSON encoding rewrites invalid UTF-8 to U+FFFD, so
// distinct keys can collapse into duplicate object keys that
// unmarshal keeps only one of, silently dropping a service account
// (or config/token entry) while the surviving set still validates.
// A count/key mismatch therefore refuses the export instead of
// handing out a backup that restores less than was exported.
func validateExportRoundTrip(backup *backupFile, data []byte) error {
	// The exact bytes must also pass import's raw-key check: a
	// stored record carrying a duplicate or case-variant secret
	// key travels verbatim into the export, and handing out a
	// file import would refuse breaks the unrestorable-backup
	// rule. The export wording names the stored file to fix.
	if err := checkExportBackupRawKeys(data); err != nil {
		return err
	}
	var roundTripped backupFile
	if err := json.Unmarshal(data, &roundTripped); err != nil {
		return fmt.Errorf("exported backup does not decode: %w", err)
	}
	if _, err := validateBackup(&roundTripped); err != nil {
		return err
	}
	return validateExportRoundTripIdentity(backup, &roundTripped)
}

// validateExportRoundTripIdentity is the key/warning identity
// half of validateExportRoundTrip, split out so the export
// handler — which already ran the raw-key check on the exact
// bytes and validateBackup on the assembled backup — does not
// pay for both a second time on the round-tripped copy. The
// identity comparison is the part only the round trip can
// judge (encoding loss collapsing/renaming keys).
func validateExportRoundTripIdentity(backup, roundTripped *backupFile) error {
	sameKeys := func(kind string, want, got map[string]json.RawMessage) error {
		if len(want) != len(got) {
			return fmt.Errorf("exported backup would lose %s entries when encoded as JSON (%d exported, %d restorable); a filename or key is probably not valid UTF-8 — rename it and export again", kind, len(want), len(got))
		}
		for key := range want {
			if _, ok := got[key]; !ok {
				return fmt.Errorf("exported backup %s key %q would not survive JSON encoding (it is probably not valid UTF-8); rename it and export again", kind, key)
			}
		}
		return nil
	}
	if err := sameKeys("service account", backup.ServiceAccounts, roundTripped.ServiceAccounts); err != nil {
		return err
	}
	if err := sameKeys("config", backup.Config, roundTripped.Config); err != nil {
		return err
	}
	if err := sameKeys("token", backup.Tokens, roundTripped.Tokens); err != nil {
		return err
	}
	if len(backup.Warnings) != len(roundTripped.Warnings) {
		return fmt.Errorf("exported backup warnings would not survive JSON encoding; a credentials filename is probably not valid UTF-8 — rename it and export again")
	}
	for i, warning := range backup.Warnings {
		if roundTripped.Warnings[i] != warning {
			return fmt.Errorf("exported backup warning %q would not survive JSON encoding (a credentials filename in it is probably not valid UTF-8); rename the file and export again", warning)
		}
	}
	return nil
}

// errExportBackupMarshal marks a marshal failure (a stored raw
// value that is not valid JSON) as distinct from a validation
// refusal, so the handler keeps its 500/409 split.
var errExportBackupMarshal = errors.New("encoding backup for export")

// errExportBackupTooLarge marks the assembled backup exceeding
// the import size limit (handler code backup_too_large).
var errExportBackupTooLarge = errors.New("backup too large")

// marshalAndValidateExportBackup marshals the assembled backup
// ONCE and validates those exact bytes: raw-key check (naming
// the stored file to fix, before validateBackup's generic
// record error can mask it), validateBackup on the assembled
// backup, the import size limit, and the round-trip key/
// warning identity. The previous sequence marshaled twice
// (preliminary compact + indented), raw-key-scanned twice and
// ran validateBackup twice, all inside the config+token locks
// on up to 5 MiB — the redundant passes are gone, every check
// still runs exactly once on the bytes being handed out.
func marshalAndValidateExportBackup(backup *backupFile) ([]byte, error) {
	// Capped at the import limit (minus the trailing newline
	// the handler adds): a stored raw value whose indented form
	// expands past it is refused by estimate, before the
	// expansion is allocated inside the locks.
	data, err := marshalIndentCapped(backup, maxBackupBytes-1)
	if err != nil {
		// A stored raw value that will not marshal — or one
		// whose expansion is over the limit — is a validation
		// refusal if the validator can name a defect in it;
		// only an unnamed marshal failure is a 500, and a valid
		// but oversized backup is the clean too-large refusal.
		if _, verr := validateBackup(backup); verr != nil {
			return nil, verr
		}
		if errors.Is(err, errIndentedJSONTooLarge) {
			return nil, fmt.Errorf("%w: Backup would exceed the %d-byte import limit, so it was not exported: it could not be restored. Remove service accounts or oversized stored values and export again.", errExportBackupTooLarge, maxBackupBytes)
		}
		return nil, fmt.Errorf("%w: %w", errExportBackupMarshal, err)
	}
	if err := checkExportBackupRawKeys(data); err != nil {
		return nil, err
	}
	// validateBackup normalizes the backup in place (padded
	// identifiers trimmed, token records rewritten); the old
	// sequence validated before the final marshal, so the
	// exported bytes carried the normalized form. Snapshot
	// the maps shallowly and re-marshal only if validation
	// actually mutated something (the rare padded-stored-
	// config case) — the normal path keeps one marshal.
	snapshot := func(m map[string]json.RawMessage) map[string]json.RawMessage {
		out := make(map[string]json.RawMessage, len(m))
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	beforeConfig := snapshot(backup.Config)
	beforeTokens := snapshot(backup.Tokens)
	beforeSAs := snapshot(backup.ServiceAccounts)
	if _, err := validateBackup(backup); err != nil {
		return nil, err
	}
	mutated := func(before, after map[string]json.RawMessage) bool {
		if len(before) != len(after) {
			return true
		}
		for k, v := range before {
			if !bytes.Equal(v, after[k]) {
				return true
			}
		}
		return false
	}
	if mutated(beforeConfig, backup.Config) ||
		mutated(beforeTokens, backup.Tokens) ||
		mutated(beforeSAs, backup.ServiceAccounts) {
		data, err = marshalIndentCapped(backup, maxBackupBytes-1)
		if err != nil {
			if errors.Is(err, errIndentedJSONTooLarge) {
				return nil, fmt.Errorf("%w: Backup would exceed the %d-byte import limit, so it was not exported: it could not be restored. Remove service accounts or oversized stored values and export again.", errExportBackupTooLarge, maxBackupBytes)
			}
			return nil, fmt.Errorf("%w: %w", errExportBackupMarshal, err)
		}
		if err := checkExportBackupRawKeys(data); err != nil {
			return nil, err
		}
	}
	// +1 for the trailing newline written by the handler: the
	// exported file must fit the import limit as downloaded.
	if len(data)+1 > maxBackupBytes {
		return nil, fmt.Errorf("%w: Backup would be %d bytes, over the %d-byte import limit, so it was not exported: it could not be restored. Remove service accounts or oversized stored values and export again.", errExportBackupTooLarge, len(data)+1, maxBackupBytes)
	}
	var roundTripped backupFile
	if err := json.Unmarshal(data, &roundTripped); err != nil {
		return nil, fmt.Errorf("exported backup does not decode: %w", err)
	}
	if err := validateExportRoundTripIdentity(backup, &roundTripped); err != nil {
		return nil, err
	}
	return data, nil
}

// validateServiceAccounts checks the backup's service-account set:
// safe filenames, plausible credential contents, no duplicate emails.
func validateServiceAccounts(sas map[string]json.RawMessage) error {
	if len(sas) > 100 {
		return fmt.Errorf("backup has too many service accounts")
	}
	seen := map[string]bool{}
	seenNames := map[string]string{}
	for name, raw := range sas {
		// Folded rules throughout (case folding + Unicode
		// normalization,
		// see foldServiceAccountFilename): on a case-insensitive
		// filesystem "SA.json" and "sa.json" are one file, on a
		// normalization-insensitive one the NFC and NFD spellings
		// of "café.json" are one file, and "OAuth_Tokens.JSON" IS
		// the token store. Reserved names, duplicates and
		// collisions are therefore judged folded, and names
		// Windows would silently alias (trailing dot or space,
		// reserved device stems, NTFS-unsafe characters) are
		// rejected outright. The suffix itself is the one
		// exception to folded judging: it must be ASCII ".json"
		// (any letter case). A non-ASCII variant ("sa.j\u017fon")
		// folds to the ".json" slot, so the folded check alone
		// accepted and installed it while the pool/export/delete
		// scanners (then ToLower-based) never saw it — an account
		// installed invisible. The scanners now share the folded
		// candidate definition so a pre-existing variant file is
		// always visible, and the variant is refused here (and at
		// export) with a rename instruction instead of being
		// installed under a look-alike suffix.
		folded := foldServiceAccountFilename(name)
		if utf8.ValidString(name) && strings.HasSuffix(folded, ".json") &&
			!drive.HasASCIIJSONSuffix(name) {
			return fmt.Errorf("backup service account filename %q does not end in an ASCII .json suffix (a non-ASCII variant such as .j\u017fon folds to the same slot as .json but is not the canonical suffix); rename it to end in .json and import again", name)
		}
		if !utf8.ValidString(name) || name != filepath.Base(name) || !drive.HasASCIIJSONSuffix(name) ||
			folded == "oauth_tokens.json" || strings.ContainsAny(name, `/\<>:"|?*`) ||
			len(name) > 255 || strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") ||
			strings.HasPrefix(name, ".") {
			return fmt.Errorf("backup service account filename %q is invalid", name)
		}
		for i := 0; i < len(name); i++ {
			if name[i] < 0x20 || name[i] == 0x7f {
				return fmt.Errorf("backup service account filename %q is invalid", name)
			}
		}
		switch stem := folded[:len(folded)-len(".json")]; stem {
		case "con", "prn", "aux", "nul",
			"com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
			"lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9":
			return fmt.Errorf("backup service account filename %q is invalid", name)
		}
		if prev, dup := seenNames[folded]; dup {
			return fmt.Errorf("backup service account filenames %q and %q collide on a case- or Unicode-normalization-insensitive filesystem", prev, name)
		}
		seenNames[folded] = name
		if len(raw) > 64<<10 {
			return fmt.Errorf("backup service account %s is too large", name)
		}
		var creds struct {
			Type        string `json:"type"`
			PrivateKey  string `json:"private_key"`
			ClientEmail string `json:"client_email"`
			TokenURI    string `json:"token_uri"`
		}
		if err := json.Unmarshal(raw, &creds); err != nil {
			return fmt.Errorf("backup service account %s is invalid JSON", name)
		}
		if creds.Type != "service_account" {
			return fmt.Errorf("backup service account %s is not a service_account credential", name)
		}
		email := strings.ToLower(config.TrimIdentifier(creds.ClientEmail))
		if !drive.ValidAccountEmail(email) {
			return fmt.Errorf("backup service account %s has an invalid client_email", name)
		}
		// The credential JSON is installed verbatim and the pool
		// hands it to Google as-is, so a padded/uppercase
		// client_email becomes the JWT issuer while the panel
		// shows the normalized address — a clean-looking account
		// that can never authenticate. Google-issued files are
		// lowercase and unpadded; anything else is a hand edit
		// to fix at the source rather than install dead. (The
		// pool normalizes a hand-edited on-disk file in memory
		// instead — see drive loadServiceAccount — but export
		// runs this validator, so the file still has to be
		// fixed before it can be backed up.)
		if creds.ClientEmail != email {
			return fmt.Errorf("backup service account %s has a non-canonical client_email (surrounding whitespace/U+FEFF or uppercase letters); fix client_email to %q and try again", name, email)
		}
		if seen[email] {
			return fmt.Errorf("backup has duplicate service accounts for %s", email)
		}
		seen[email] = true
		if err := validateServiceAccountPrivateKey(creds.PrivateKey); err != nil {
			return fmt.Errorf("backup service account %s has no usable private_key: %w", name, err)
		}
		// Pin token_uri to Google's token endpoints: the pool hands
		// this credential to the Google auth library, which would
		// otherwise POST a signed JWT assertion (and receive access
		// tokens) at whatever host a crafted backup named. Both the
		// current and the legacy Google endpoint spellings are
		// accepted; anything else — including a missing token_uri,
		// which Google-issued files always carry — is refused on
		// import and export alike (export runs this validator).
		switch creds.TokenURI {
		case "https://oauth2.googleapis.com/token",
			"https://www.googleapis.com/oauth2/v4/token":
		default:
			return fmt.Errorf("backup service account %s has a token_uri that is not a Google token endpoint; fix token_uri to https://oauth2.googleapis.com/token and try again", name)
		}
	}
	return nil
}

// validateServiceAccountPrivateKey requires a real PEM-encoded RSA
// private key (PKCS#8 "PRIVATE KEY" as Google issues, or PKCS#1
// "RSA PRIVATE KEY"), at least 2048 bits, with no trailing data or
// extra PEM blocks. A substring check for "BEGIN PRIVATE KEY" let a
// crafted/truncated key into the pool, where it failed only later at
// token-exchange time as a clean-looking dead account.
// Service-account RSA key bounds: Google issues 2048-bit keys
// (~1.7 KiB PEM); 8192 bits (~6.5 KiB PEM) is generous headroom.
// The length cap is judged before pem.Decode and the bit-length
// bounds before the expensive key.Validate, so a crafted backup
// cannot make validation parse or validate an arbitrarily large
// key inside the import locks (the raw record cap alone allowed
// a ~64 KiB private_key string).
const (
	maxServiceAccountPrivateKeyBytes = 8 << 10
	maxServiceAccountPrivateKeyBits  = 8192
)

func validateServiceAccountPrivateKey(pemText string) error {
	if len(pemText) > maxServiceAccountPrivateKeyBytes {
		return fmt.Errorf("private_key is %d bytes, over the %d-byte limit for an RSA private key", len(pemText), maxServiceAccountPrivateKeyBytes)
	}
	if strings.Contains(pemText, "YOUR_PRIVATE_KEY") {
		return fmt.Errorf("private_key is a template placeholder")
	}
	block, rest := pem.Decode([]byte(pemText))
	if block == nil {
		return fmt.Errorf("private_key is not a PEM block")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return fmt.Errorf("private_key has trailing data after the PEM block")
	}
	var key *rsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return fmt.Errorf("private_key is not a valid PKCS#8 private key")
		}
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return fmt.Errorf("private_key is not an RSA private key")
		}
		key = rsaKey
	case "RSA PRIVATE KEY":
		parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return fmt.Errorf("private_key is not a valid PKCS#1 RSA private key")
		}
		key = parsed
	default:
		return fmt.Errorf("private_key PEM block type %q is not a private key", block.Type)
	}
	// BitLen is cheap; Validate's primality work is not, so the
	// bounds are judged first.
	if key.N == nil {
		return fmt.Errorf("private_key RSA key is invalid")
	}
	if key.N.BitLen() < 2048 {
		return fmt.Errorf("private_key RSA key is %d bits, below the 2048-bit minimum", key.N.BitLen())
	}
	if key.N.BitLen() > maxServiceAccountPrivateKeyBits {
		return fmt.Errorf("private_key RSA key is %d bits, over the %d-bit maximum", key.N.BitLen(), maxServiceAccountPrivateKeyBits)
	}
	if err := key.Validate(); err != nil {
		return fmt.Errorf("private_key RSA key is invalid")
	}
	return nil
}

// serviceAccountCollision reports the first backup SA filename that
// collides (folded: case folding + Unicode normalization) with an
// existing credentials-dir entry that is NOT a service account:
// installing would destroy that file, and rollback (which only captures
// service accounts) could not restore it. A case- or
// normalization-variant service-account file is not a collision —
// it is the same account slot being replaced. Matching entries
// are stat-capped in aggregate before any is read (a directory
// planted with folded duplicates of one incoming name must not
// make the probe read unbounded bytes inside the locks).
func serviceAccountCollision(dir string, files map[string][]byte) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	want := map[string]string{}
	for name := range files {
		want[foldServiceAccountFilename(name)] = name
	}
	type match struct {
		entryName, incoming string
		isDir               bool
	}
	var matches []match
	for _, entry := range entries {
		name, collides := want[foldServiceAccountFilename(entry.Name())]
		if !collides {
			continue
		}
		matches = append(matches, match{entry.Name(), name, entry.IsDir()})
	}
	if len(matches) > maxServiceAccountCollisionEntries {
		return "", fmt.Errorf("%w: %d credentials files collide (folded) with the backup service-account names, over the %d-entry probe limit; remove the duplicate .json files from the credentials directory and import again", errServiceAccountAggregateTooLarge, len(matches), maxServiceAccountCollisionEntries)
	}
	var totalBytes int64
	for _, m := range matches {
		if m.isDir {
			continue
		}
		info, serr := os.Stat(filepath.Join(dir, m.entryName))
		if serr != nil {
			return "", serr
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > maxServiceAccountCollisionBytes-totalBytes {
			return "", fmt.Errorf("%w: credentials files colliding with the backup service-account names total over %d bytes (file %q pushes the probe past the limit); remove or shrink the oversized .json files in the credentials directory and import again", errServiceAccountAggregateTooLarge, maxServiceAccountCollisionBytes, m.entryName)
		}
		totalBytes += info.Size()
	}
	for _, m := range matches {
		if m.isDir {
			return m.incoming, nil
		}
		data, rerr := drive.ReadServiceAccountCandidate(filepath.Join(dir, m.entryName))
		if rerr != nil {
			return "", rerr
		}
		if !isServiceAccountJSON(data) {
			return m.incoming, nil
		}
	}
	return "", nil
}

// installCollisionFromSnapshot is serviceAccountCollision
// judged from the snapshot installServiceAccounts just read,
// instead of re-reading every colliding file a second time:
// an entry in the snapshot is a service account (same slot,
// no collision); a folded-matching candidate absent from the
// snapshot was read and classified non-service-account (or
// appeared after the snapshot — refusing is the safe side);
// a directory is a collision. The import preflight still uses
// serviceAccountCollision, which has no snapshot to reuse.
func installCollisionFromSnapshot(dir string, existing map[string][]byte, files map[string][]byte) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	want := map[string]string{}
	for name := range files {
		want[foldServiceAccountFilename(name)] = name
	}
	for _, entry := range entries {
		name, collides := want[foldServiceAccountFilename(entry.Name())]
		if !collides {
			continue
		}
		if entry.IsDir() {
			return name, nil
		}
		if _, isSA := existing[entry.Name()]; isSA {
			continue
		}
		return name, nil
	}
	return "", nil
}

// installServiceAccounts replaces the credentials dir's service
// account set with files (name -> contents): writes each atomically
// and removes service-account files that are not in the set.
// Non-service-account files are never touched. Keep-set membership
// is folded (case folding + Unicode normalization): an existing
// "SA.json" kept by an incoming "sa.json" — or an NFD-spelled
// file kept by its NFC spelling — is removed BEFORE the write (on a case- or
// normalization-insensitive filesystem they are the same file, so
// removing after the write would delete the just-installed
// account; on a sensitive one the old spelling must not linger as
// a duplicate).
func installServiceAccounts(dir string, files map[string][]byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	existing, _, err := readServiceAccounts(dir)
	if err != nil {
		return err
	}
	if collision, cerr := installCollisionFromSnapshot(dir, existing, files); cerr != nil {
		return fmt.Errorf("checking service account %s: %w", collision, cerr)
	} else if collision != "" {
		return fmt.Errorf("credentials file %s already exists and is not a service account; refusing to overwrite it", collision)
	}
	keepFolded := map[string]string{}
	for name := range files {
		keepFolded[foldServiceAccountFilename(name)] = name
	}
	// Remove first: every existing SA not kept under its exact name
	// (not in the set at all, or kept only under a case- or
	// normalization-variant spelling that is about to be written).
	for name := range existing {
		if keepFolded[foldServiceAccountFilename(name)] != name {
			if err := removeAndSyncDir(filepath.Join(dir, name)); err != nil {
				return fmt.Errorf("removing service account %s: %w", name, err)
			}
		}
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := writeFileAtomic(filepath.Join(dir, name), files[name]); err != nil {
			return fmt.Errorf("writing service account %s: %w", name, err)
		}
	}
	return nil
}

// writeExportReadError answers a failed config/token read during
// export. A duplicate, invalid-UTF-8 or unpaired-surrogate
// top-level key is the
// operator's file to fix and exporting would silently drop or
// rename an entry, so it is a clear 409 refusal naming the file
// and the fix; anything else stays a 500 read failure.
func writeExportReadError(w http.ResponseWriter, what string, err error) {
	switch {
	case errors.Is(err, errStateFileTooLarge):
		writeJSON(w, http.StatusConflict, map[string]interface{}{
			"detail": "Backup export refused: " + strings.TrimPrefix(err.Error(), errStateFileTooLarge.Error()+": ") + ". Nothing was exported.",
			"code":   "state_file_too_large",
		})
	case errors.Is(err, errStateFileNotRegular):
		writeJSON(w, http.StatusConflict, map[string]interface{}{
			"detail": "Backup export refused: " + trimStateFileSentinel(err) + ". Nothing was exported.",
			"code":   "state_file_not_regular",
		})
	case errors.Is(err, errDuplicateTopLevelKey):
		writeJSON(w, http.StatusConflict, map[string]interface{}{
			"detail": "Backup export refused: " + err.Error(),
			"code":   "duplicate_top_level_key",
		})
	case errors.Is(err, errInvalidUTF8TopLevelKey):
		writeJSON(w, http.StatusConflict, map[string]interface{}{
			"detail": "Backup export refused: " + err.Error(),
			"code":   "invalid_utf8_top_level_key",
		})
	case errors.Is(err, errUnpairedSurrogateTopLevelKey):
		writeJSON(w, http.StatusConflict, map[string]interface{}{
			"detail": "Backup export refused: " + err.Error(),
			"code":   "unpaired_surrogate_top_level_key",
		})
	default:
		writeBackup500(w, "reading "+what+" for export", err)
	}
}

// ExportBackup handles GET /api/admin/backup: downloads the backup JSON.
// With an X-Backup-Passphrase-B64 header (min 12 bytes) the download
// is the encrypted envelope instead; without it, plaintext — but
// only with the explicit X-Backup-Confirm-Plaintext:
// contains-secrets header. Step-up proof is required either way.
// The config+token locks are taken first and step-up is verified
// inside them, so the proof, the snapshot and the keys that decrypt
// it are one consistent moment: no settings change, connect/delete
// token mutation or import can interleave. The assembled backup is
// validated with the import validator before download, and the
// marshaled bytes are round-tripped through the same validator; an
// unrestorable backup (short legacy keys, plaintext secrets, a
// session_version import would reject, an env-only token key, a
// non-UTF-8 credentials filename JSON cannot represent) fails
// loudly instead of producing a file that only fails at restore time.
func ExportBackup(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if journalPendingBlock(cfg, w) {
			return
		}
		// Passphrase shape is validated before the locks/step-up.
		// The argon2 slot is claimed only after the snapshot is
		// validated (below), and the TOTP code is consumed only
		// after the slot is held: a busy semaphore, a fingerprint
		// refusal or an unrestorable snapshot must not burn it,
		// and the slot is never held across step-up, snapshot
		// validation or the client write.
		passphrase, _, passphraseValid := backupPassphraseFromHeader(r)
		if !passphraseValid {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"detail": "Backup passphrase header is not valid base64. Nothing was exported.",
				"code":   "backup_passphrase_invalid",
			})
			return
		}
		if backupPassphraseTooLong(passphrase) {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"detail": fmt.Sprintf("Backup passphrase is too long (maximum %d characters). Nothing was exported.", maxBackupPassphraseRunes),
				"code":   "backup_passphrase_too_long",
			})
			return
		}
		if passphrase != "" && utf8.RuneCountInString(passphrase) < minBackupPassphraseRunes {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"detail": fmt.Sprintf("Backup passphrase is too short (minimum %d characters). Nothing was exported.", minBackupPassphraseRunes),
				"code":   "backup_passphrase_too_short",
			})
			return
		}
		if passphrase != "" && backupPassphraseWeak(passphrase) {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"detail": "Backup passphrase is too weak. Use at least 16 characters, or 12+ mixing upper/lowercase, digits and symbols, without common words or sequences. Nothing was exported.",
				"code":   "backup_passphrase_too_weak",
			})
			return
		}
		// Snapshot proof before the locks (bcrypt outside them);
		// confirmed under the locks below.
		proof, ok := verifyStepUpDeferred(cfg, w, r, nil, stepUpBoth)
		if !ok {
			return
		}
		// Plaintext gate, after step-up proof (so unauthenticated
		// callers still get the step-up refusal, and no TOTP code
		// is consumed — consumption is deferred below) and before
		// the locks/snapshot: without a passphrase the file holds
		// every OAuth token and the keys that decrypt every
		// secret, so it needs an explicit acknowledgement, not
		// merely an absent passphrase header.
		if passphrase == "" &&
			r.Header.Get(backupPlaintextConfirmHeader) != backupPlaintextConfirmValue {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"detail": "Plaintext backup export requires explicit confirmation: the file contains OAuth tokens and the keys that decrypt every stored secret. Send header " + backupPlaintextConfirmHeader + ": " + backupPlaintextConfirmValue + ", or export with a backup passphrase (encrypted backup). Nothing was exported.",
				"code":   "backup_plaintext_confirmation_required",
			})
			return
		}
		unlockWrites, lockErr := cfg.LockWritesContext(r.Context())
		if lockErr != nil {
			writeBackupBusy(w)
			return
		}
		unlockTokens, lockErr := cfg.LockTokensContext(r.Context())
		if lockErr != nil {
			unlockWrites()
			writeBackupBusy(w)
			return
		}
		unlocked := false
		unlockAll := func() {
			if !unlocked {
				unlocked = true
				unlockTokens()
				unlockWrites()
			}
		}
		defer unlockAll()

		// Both factors when TOTP is enabled: the export contains
		// every key that decrypts every stored secret, so neither a
		// leaked password nor a stolen authenticator code alone
		// suffices. Under the locks: journal state, session
		// validity and the proof's credential generation are
		// rechecked (a revocation/rotation/import marking
		// pending while this queued must refuse, 503/401/403);
		// TOTP consumption stays deferred until the snapshot
		// validates and the argon2 slot is held.
		if !proof.checkGenerationLocked(cfg, w, r) ||
			!requireBackupSessionStillValid(cfg, w, r) {
			return
		}
		totpCounter, consumeTOTP, totpSecretHash := proof.counter, proof.consume, proof.secretHash
		// Fingerprint preflight: never export a config file that
		// changed semantically on disk behind the server's back —
		// the snapshot would mix the on-disk config with the
		// in-memory tokens/keys and might not restore.
		if err := cfg.VerifyConfigFileUnchanged(); err != nil {
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"detail": "Backup export refused: " + err.Error(),
				"code":   "config_changed_on_disk",
			})
			return
		}
		configRaw, err := readRawObject(cfg.ConfigPath())
		if err != nil {
			writeExportReadError(w, "config", err)
			return
		}
		// An env-supplied token key is never persisted, so a
		// PLAINTEXT backup cannot contain it and would not be
		// restorable — fail loudly. An ENCRYPTED backup may
		// include it: the envelope is exactly the protection the
		// env-only key was kept out of plaintext files for, and
		// including it makes the restore self-contained.
		envKeyIncluded := false
		if cfg.TokenKeyFromEnv() {
			fileKey, _ := backupConfigString(configRaw, "token_encryption_key")
			if fileKey != cfg.TokenKey() {
				if passphrase == "" {
					writeJSON(w, http.StatusConflict, map[string]interface{}{
						"detail": "The token encryption key comes from the TOKEN_ENCRYPTION_KEY environment variable and is not stored in the config file, so a plaintext backup would not be restorable. Export with a backup passphrase (encrypted backup), or unset the variable after putting the key in oauth_config.json.",
						"code":   "env_secret_not_exportable",
					})
					return
				}
				keyJSON, _ := json.Marshal(cfg.TokenKey())
				configRaw["token_encryption_key"] = keyJSON
				envKeyIncluded = true
			}
		}
		tokensRaw, err := readRawObject(filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json"))
		if err != nil {
			writeExportReadError(w, "token store", err)
			return
		}
		saFiles, skipped, err := readServiceAccounts(cfg.CredentialsDir())
		if err != nil {
			if errors.Is(err, errServiceAccountAggregateTooLarge) {
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": "Backup export refused: " + strings.TrimPrefix(err.Error(), errServiceAccountAggregateTooLarge.Error()+": ") + ". Nothing was exported.",
					"code":   "service_accounts_too_large",
				})
				return
			}
			writeBackup500(w, "reading service accounts for export", err)
			return
		}
		// A non-UTF-8 credentials filename cannot be represented
		// in the JSON backup: encoding would rewrite it to
		// U+FFFD, renaming the restored account or collapsing
		// two accounts into one key. Refuse loudly (see
		// validateExportCredentialFilenames) instead of handing
		// out a backup that silently drops an account.
		if err := validateExportCredentialFilenames(saFiles, skipped); err != nil {
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"detail": "Backup export refused: " + err.Error(),
				"code":   "invalid_credentials_filename",
			})
			return
		}
		saRaw := make(map[string]json.RawMessage, len(saFiles))
		for name, data := range saFiles {
			saRaw[name] = json.RawMessage(data)
		}
		// Aggregated + capped (see exportWarnings): the export
		// must never produce warnings its own validator rejects.
		envLocked := cfg.EnvLockedKeys()
		if envKeyIncluded {
			// The env token key IS captured (inside the
			// envelope), so it must not be listed as missing.
			filtered := envLocked[:0]
			for _, k := range envLocked {
				if k != "token_encryption_key" {
					filtered = append(filtered, k)
				}
			}
			envLocked = filtered
		}
		warnings := exportWarnings(skipped, envLocked)
		if envKeyIncluded {
			warnings = append(warnings, capBackupWarning(
				"the token encryption key supplied via the TOKEN_ENCRYPTION_KEY environment variable is included in this encrypted backup, so the restore is self-contained; keep the backup passphrase safe"))
		}
		backup := backupFile{
			Version:         1,
			ExportedAt:      time.Now().UTC().Format(time.RFC3339),
			Warning:         backupWarning,
			Config:          configRaw,
			Tokens:          tokensRaw,
			ServiceAccounts: saRaw,
			Warnings:        warnings,
		}
		// Marshal once and validate the exact bytes (raw-key
		// check, import validator, size limit, round-trip
		// identity — see marshalAndValidateExportBackup).
		data, err := marshalAndValidateExportBackup(&backup)
		if err != nil {
			switch {
			case errors.Is(err, errExportBackupMarshal):
				writeBackup500(w, "encoding backup for export", err)
			case errors.Is(err, errExportBackupTooLarge):
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": strings.TrimPrefix(err.Error(), errExportBackupTooLarge.Error()+": "),
					"code":   "backup_too_large",
				})
			default:
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": "Backup would not be restorable, so it was not exported: " + err.Error() + ". Fix the stored configuration first (see the server log / set-password), then export again.",
					"code":   "backup_not_restorable",
				})
			}
			return
		}
		// Encrypted-size precheck, still before the argon2 slot
		// is claimed and before the deferred TOTP code is
		// consumed (step-up proof itself was already verified
		// above — this only avoids burning the one-time code
		// and a derivation on an envelope that cannot fit the
		// import limit; base64 inflates it ~4/3, so a plaintext
		// under the limit can still envelope over it).
		if passphrase != "" {
			if size := encryptedBackupEnvelopeSize(len(data)); size > maxBackupBytes {
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": fmt.Sprintf("Encrypted backup would be %d bytes, over the %d-byte import limit, so it was not exported: it could not be restored. Remove service accounts or oversized stored values and export again.", size, maxBackupBytes),
					"code":   "backup_too_large",
				})
				return
			}
		}
		encrypted := passphrase != ""
		accountCount, saCount := len(tokensRaw), len(saRaw)
		var releaseArgon2 func()
		// argonReleaseTransferred: on derivation abandonment
		// (client disconnect) the background goroutine owns the
		// release; the handler must not also release.
		argonReleaseTransferred := false
		if encrypted {
			// Claim the slot only now — snapshot validated, locks
			// still held but the wait is a short try so a busy
			// semaphore neither blocks mutations nor burns the
			// deferred TOTP code.
			release, ok := acquireBackupArgon2Wait(cfg, r, 64<<10, 250*time.Millisecond)
			if !ok {
				writeBackupBusy(w)
				return
			}
			releaseArgon2 = release
			defer func() {
				if !argonReleaseTransferred {
					releaseArgon2()
				}
			}()
		}
		if !consumeDeferredStepUp(cfg, w, r, totpCounter, consumeTOTP, totpSecretHash) {
			return
		}
		// Release the locks before the argon2 encryption and the
		// client write: the snapshot bytes are immutable now, and
		// seconds of KDF work (or a slow download) must not block
		// settings/token mutations.
		unlockAll()
		if encrypted {
			envelope, eerr := encryptBackupEnvelopeContext(r.Context(), data, passphrase, releaseArgon2)
			if errors.Is(eerr, errBackupDerivationAbandoned) {
				// Client disconnected mid-derivation; the
				// background goroutine releases the slot when
				// the work actually finishes. Nothing to write.
				argonReleaseTransferred = true
				return
			}
			// Derivation done: free the slot before the size check,
			// audit and client write. Release is idempotent, so
			// the deferred call above stays as a safety net.
			releaseArgon2()
			if eerr != nil {
				if r.Context().Err() != nil {
					return
				}
				writeBackup500(w, "encrypting backup for export", eerr)
				return
			}
			// The envelope must fit the import body limit as
			// downloaded (base64 inflates it ~4/3).
			if len(envelope) > maxBackupBytes {
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": fmt.Sprintf("Encrypted backup would be %d bytes, over the %d-byte import limit, so it was not exported: it could not be restored. Remove service accounts or oversized stored values and export again.", len(envelope), maxBackupBytes),
					"code":   "backup_too_large",
				})
				return
			}
			data = envelope
		}
		// Session recheck after the unlocked encryption phase,
		// before the envelope (or plaintext) is written: a
		// session revoked/expired while argon2 ran must not
		// receive the backup. The under-lock check above is too
		// early to cover the derivation window.
		if r.Context().Err() != nil {
			return
		}
		if !requireBackupSessionStillValid(cfg, w, r) {
			return
		}
		auditLog(cfg, "backup_exported", fmt.Sprintf("%d account(s), %d service account(s), encrypted=%v", accountCount, saCount, encrypted))
		filename := "drivestash-backup-" + time.Now().Format("20060102") + ".json"
		if encrypted {
			filename = "drivestash-backup-" + time.Now().Format("20060102") + ".encrypted.json"
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", contentDisposition(filename))
		if len(data) == 0 || data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		// Bounded write: a slow-read client must not pin the
		// handler (the argon2 slot is already released).
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(2 * time.Minute))
		_, _ = w.Write(data)
	})
}

// backupConfigString extracts a string field from the raw backup config.
func backupConfigString(cfg map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := cfg[key]
	if !ok {
		return "", false
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", false
	}
	return v, true
}

// backupConfigInt extracts a non-negative integer field with the same
// tolerant spellings the config loader migrates (float cap, numeric
// string), bounded by max. Loader and import validator must agree, or
// a backup could install a config the next startup rejects.
func backupConfigInt(cfg map[string]json.RawMessage, key string, max int64) (int64, bool, error) {
	raw, ok := cfg[key]
	if !ok {
		return 0, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return 0, true, fmt.Errorf("backup config %s is invalid", key)
	}
	var parsed int64
	parseFloat := func(f float64) (int64, error) {
		if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > float64(max) {
			return 0, fmt.Errorf("backup config %s must be between 0 and %d", key, max)
		}
		return int64(math.Round(f)), nil
	}
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			parsed = i
		} else if f, ferr := n.Float64(); ferr == nil {
			p, perr := parseFloat(f)
			if perr != nil {
				return 0, true, perr
			}
			parsed = p
		} else {
			return 0, true, fmt.Errorf("backup config %s must be a non-negative integer", key)
		}
	case string:
		trimmed := strings.TrimSpace(n)
		if i, err := parseExactInt(trimmed); err == nil {
			parsed = i
		} else if f, ferr := strconv.ParseFloat(trimmed, 64); ferr == nil {
			p, perr := parseFloat(f)
			if perr != nil {
				return 0, true, perr
			}
			parsed = p
		} else {
			return 0, true, fmt.Errorf("backup config %s must be a non-negative integer", key)
		}
	default:
		return 0, true, fmt.Errorf("backup config %s must be a non-negative integer", key)
	}
	if parsed < 0 || parsed > max {
		return 0, true, fmt.Errorf("backup config %s must be between 0 and %d", key, max)
	}
	return parsed, true, nil
}

func parseExactInt(s string) (int64, error) {
	var v int64
	_, err := fmt.Sscan(s, &v)
	if err != nil || fmt.Sprint(v) != s {
		return 0, fmt.Errorf("not an integer")
	}
	return v, nil
}

var backupStringKeys = []string{
	"secret_key", "token_encryption_key", "client_id", "client_secret",
	"redirect_uri", "admin_password_hash", "admin_username", "totp_secret",
	"root_folder_id", "primary_download_account", "backend_url", "auth_url",
}

// validateBackup checks the backup fully BEFORE anything on disk is
// touched. It is deliberately strict — a backup is a credential file,
// and importing a malformed one must never lock the admin out, resurrect
// sessions, or install undecryptable/plaintext secrets:
//
//   - secret_key and token_encryption_key are both required and at
//     least 32 chars, and on IMPORT additionally not weak by
//     crypto.WeakSecretKey however long they are (export still
//     accepts a legacy weak key so the install can be migrated;
//     importing one would install a guessable session-signing /
//     secret-encryption key);
//   - on IMPORT, admin_domain_only=true is refused when this
//     install has no APP_DOMAIN and no ADMIN_DOMAIN_ONLY env
//     override, because installing it would block local admin
//     access and lock the operator out;
//   - a legacy backup without a token key, whose
//     tokens were sealed under secret_key, is rejected rather than
//     trial-loaded into minting a fresh key that makes every token
//     undecryptable; equal keys are accepted because the legacy
//     migration persists secret_key as the token key);
//   - session_version is within the loader's bound (MaxSessionVersion),
//     so import can never install a version startup would reject;
//   - admin_password_hash is a well-formed bcrypt hash with cost 4-16;
//   - known config keys have exactly their expected JSON types;
//   - client_secret / totp_secret / token secret fields are enc:vN:
//     sealed (never plaintext) and decryptable with the backup's key;
//   - a TOTP secret decodes to >=16 bytes (and, on import,
//     <=64 bytes) and its replay counter is
//     not in the future (a future counter would reject every code);
//   - every token record is a strict object with a usable refresh
//     token and the Drive scope, keyed by a lowercase email;
//   - non-secret identifier/URL fields (admin_username, client_id,
//     root_folder_id, primary_download_account, redirect_uri,
//     backend_url, auth_url) are normalized as at config load and
//     installed normalized; secret fields are never trimmed.
//
// Returns the backup's session_version. Contents are never included in
// error messages.
// backupRevokedGrantAccounts returns the sorted account
// emails whose restored refresh/access token is on the
// recently-revoked denylist (a DeleteAccount revoke that
// completed while this import queued on accountGrantMu).
// Records were already validated/decryptable by
// validateBackup; undecryptable fields are skipped here.
func backupRevokedGrantAccounts(backup *backupFile) []string {
	tokenKey, ok := backupConfigString(backup.Config, "token_encryption_key")
	if !ok {
		return nil
	}
	aead, err := crypto.NewSecretAEAD(tokenKey)
	if err != nil {
		return nil
	}
	var out []string
	for email, raw := range backup.Tokens {
		var rec drive.TokenRecord
		if json.Unmarshal(raw, &rec) != nil {
			continue
		}
		refresh, _ := decryptBackupSecret(aead, rec.RefreshToken,
			"drive:"+email+":refresh_token")
		access, _ := decryptBackupSecret(aead, rec.Token,
			"drive:"+email+":token")
		if grantTokenRecentlyRevoked(refresh, access) {
			out = append(out, email)
		}
	}
	sort.Strings(out)
	return out
}

// validateBackup is the export-direction validator: everything
// import checks except the import-only refusals (weak keys,
// admin_domain_only without APP_DOMAIN, oversized TOTP secret),
// so a legacy install can still export a backup for migration.
func validateBackup(backup *backupFile) (int64, error) {
	return validateBackupMode(backup, false, nil)
}

// validateBackupForImport is validateBackup plus the
// import-only refusals, judged against the live install cfg
// (APP_DOMAIN / env overrides). cfg may be nil, in which case
// the admin_domain_only lockout check cannot run and is skipped.
func validateBackupForImport(backup *backupFile, cfg *config.Config) (int64, error) {
	return validateBackupMode(backup, true, cfg)
}

func validateBackupMode(backup *backupFile, forImport bool, cfg *config.Config) (int64, error) {
	if len(backup.Config) > 256 {
		return 0, fmt.Errorf("backup config has too many keys")
	}
	if len(backup.Tokens) > 1000 {
		return 0, fmt.Errorf("backup has too many token records")
	}
	if backup.ExportedAt != "" {
		if _, err := time.Parse(time.RFC3339, backup.ExportedAt); err != nil {
			return 0, fmt.Errorf("backup exported_at is invalid")
		}
	}
	for _, key := range backupStringKeys {
		if raw, present := backup.Config[key]; present {
			var v string
			if err := json.Unmarshal(raw, &v); err != nil {
				return 0, fmt.Errorf("backup config %s must be a string", key)
			}
		}
	}
	secretKey, ok := backupConfigString(backup.Config, "secret_key")
	if !ok || len(secretKey) < 32 || secretKey == "SUPER_SECRET_SECURITY_KEY_CHANGE_ME" {
		return 0, fmt.Errorf("backup config secret_key is missing or too short (minimum 32 characters)")
	}
	tokenKey, ok := backupConfigString(backup.Config, "token_encryption_key")
	if !ok || len(tokenKey) < 32 {
		return 0, fmt.Errorf("backup config token_encryption_key is missing or too short (minimum 32 characters); legacy backups without one cannot be imported")
	}
	if forImport && crypto.WeakSecretKey(secretKey) {
		return 0, fmt.Errorf("backup config secret_key is too weak (it looks human-chosen or low-entropy, however long it is); rotate secret_key to a generated key of at least 32 random characters on the source server, export a fresh backup, and import that instead")
	}
	if forImport && crypto.WeakSecretKey(tokenKey) {
		return 0, fmt.Errorf("backup config token_encryption_key is too weak (it looks human-chosen or low-entropy, however long it is); refusing to import it — export a fresh backup from a server with a generated token encryption key (rotating that key means reconnecting accounts and re-entering secrets) and import that instead")
	}
	// tokenKey == secretKey is the migrated-legacy state (see above)
	// and restores fine; the backup contains both keys either way.
	hash, ok := backupConfigString(backup.Config, "admin_password_hash")
	if !ok || hash == "" {
		return 0, fmt.Errorf("backup config has no admin_password_hash; refusing to import a backup that would lock the admin out")
	}
	if cost, valid := crypto.BcryptCost(hash); !valid || cost < 4 || cost > 16 {
		return 0, fmt.Errorf("backup config admin_password_hash is not a valid bcrypt hash with cost 4-16")
	}
	// Non-secret identifier/URL fields are normalized exactly like
	// config load and the settings/OAuth write paths, and the
	// normalized value is installed (the primary_download_account
	// pattern): a backup carrying " <root-id> " or a padded
	// client_id validates and restores to values that actually
	// match Drive/Google instead of being rejected — or worse,
	// installed unmatchable. Export runs this same validator over
	// the raw stored config, so a padded stored config exports
	// trimmed/canonical rather than refusing (client_id) or
	// handing out an unmatchable root. Secret fields
	// (secret_key, token_encryption_key, client_secret,
	// totp_secret, admin_password_hash) are never trimmed.
	installNormalized := func(key, normalized string) {
		if current, present := backupConfigString(backup.Config, key); present && current != normalized {
			raw, _ := json.Marshal(normalized)
			backup.Config[key] = raw
		}
	}
	trimmedField := func(key string) (string, bool) {
		v, present := backupConfigString(backup.Config, key)
		if !present {
			return "", false
		}
		trimmed := config.TrimIdentifier(v)
		installNormalized(key, trimmed)
		return trimmed, true
	}
	if name, present := trimmedField("admin_username"); present {
		if name == "" || len(name) > 64 || strings.ContainsAny(name, " \t\r\n\uFEFF") {
			return 0, fmt.Errorf("backup config admin_username is invalid")
		}
	}
	if clientID, present := trimmedField("client_id"); present && clientID != "" {
		if !config.ValidGoogleClientID(clientID) {
			return 0, fmt.Errorf("backup config client_id is invalid")
		}
	}
	// root_folder_id has no shape check beyond this (empty and the
	// placeholder are restorable unconfigured states, as at load);
	// trimming is what makes a padded value usable. A
	// whitespace-only root installs as empty and the loader
	// substitutes the placeholder, exactly as a hand-edited
	// config behaves. Internal U+FEFF is the one exception: no
	// Drive ID contains it and the loader would placeholder it,
	// so refuse rather than install a root that silently
	// unconfigures itself on the next load.
	if root, present := trimmedField("root_folder_id"); present {
		// Empty and the placeholder are restorable unconfigured
		// states; anything else must be a well-formed Drive ID
		// (the settings validator's shape), so an import cannot
		// install a root no listing/ancestry check can ever match
		// (path separators, spaces, overlong values).
		if strings.Contains(root, "\uFEFF") ||
			(root != "" && root != rootPlaceholder && !isValidDriveID(root)) {
			return 0, fmt.Errorf("backup config root_folder_id is invalid")
		}
	}
	if uri, present := backupConfigString(backup.Config, "redirect_uri"); present {
		canon, err := config.CanonicalRedirectURL(uri)
		if err != nil {
			return 0, fmt.Errorf("backup config redirect_uri is invalid")
		}
		installNormalized("redirect_uri", canon)
	}
	for _, key := range []string{"backend_url", "auth_url"} {
		if u, present := backupConfigString(backup.Config, key); present {
			canon, err := config.CanonicalOriginURL(u)
			if err != nil {
				return 0, fmt.Errorf("backup config %s is invalid", key)
			}
			installNormalized(key, canon)
		}
	}
	if primary, present := backupConfigString(backup.Config, "primary_download_account"); present {
		// Trim + lowercase; pool emails are canonical lowercase.
		normalized := strings.ToLower(config.TrimIdentifier(primary))
		if normalized != "" && !drive.ValidAccountEmail(normalized) {
			return 0, fmt.Errorf("backup config primary_download_account is invalid")
		}
		installNormalized("primary_download_account", normalized)
	}
	if raw, present := backup.Config["admin_domain_only"]; present {
		var b bool
		var str string
		var num float64
		domainOnly := false
		if json.Unmarshal(raw, &b) == nil {
			domainOnly = b
		} else if json.Unmarshal(raw, &str) == nil {
			switch strings.ToLower(strings.TrimSpace(str)) {
			case "1", "true", "yes", "on", "y", "t", "enabled":
				domainOnly = true
			case "0", "false", "no", "off", "n", "f", "disabled":
			default:
				return 0, fmt.Errorf("backup config admin_domain_only must be a boolean")
			}
		} else if json.Unmarshal(raw, &num) == nil && (num == 0 || num == 1) {
			// Legacy numeric boolean, as the loader migrates.
			domainOnly = num == 1
		} else {
			return 0, fmt.Errorf("backup config admin_domain_only must be a boolean")
		}
		// Importing admin_domain_only=true into an install with
		// no APP_DOMAIN blocks loopback/local admin access with
		// no domain that could satisfy the gate — a total
		// lockout the settings path already refuses to create
		// (round 13). An ADMIN_DOMAIN_ONLY env override wins
		// over the file value, so the imported value cannot
		// take effect and the import is safe either way.
		if forImport && domainOnly && cfg != nil && !cfg.AppDomainSet() {
			envOverridden := false
			for _, key := range cfg.EnvLockedKeys() {
				if key == "admin_domain_only" {
					envOverridden = true
					break
				}
			}
			if !envOverridden {
				return 0, fmt.Errorf("backup config admin_domain_only is true but APP_DOMAIN is not set on this server, so importing it would block local admin access and lock you out; set APP_DOMAIN to your panel domain (or ADMIN_DOMAIN_ONLY=false) and restart the server, then import again, or edit the backup to set admin_domain_only to false")
			}
		}
	}
	if _, _, err := backupConfigInt(backup.Config, "account_storage_cap_bytes", 1<<62); err != nil {
		return 0, err
	}
	backupSV, _, err := backupConfigInt(backup.Config, "session_version", config.MaxSessionVersion)
	if err != nil {
		return 0, err
	}
	totpCounter, counterPresent, err := backupConfigInt(backup.Config, "totp_last_counter", 1<<62)
	if err != nil {
		return 0, err
	}
	// A counter ahead of now would make every authenticator code a
	// "replay" until wall-clock catches up. Old counters (an old
	// backup) are fine. One step of drift is allowed.
	if counterPresent && totpCounter > time.Now().Unix()/30+1 {
		return 0, fmt.Errorf("backup config totp_last_counter is in the future")
	}

	if raw, present := backup.Config["revoked_jtis"]; present {
		var denylist map[string]json.RawMessage
		if json.Unmarshal(raw, &denylist) != nil || len(denylist) > 4096 {
			return 0, fmt.Errorf("backup config revoked_jtis is invalid")
		}
		for jti, expRaw := range denylist {
			var exp int64
			if len(jti) > 128 || json.Unmarshal(expRaw, &exp) != nil || exp < 0 {
				return 0, fmt.Errorf("backup config revoked_jtis is invalid")
			}
		}
	}
	if len(backup.Warnings) > maxBackupWarnings {
		return 0, fmt.Errorf("backup has too many warnings")
	}
	for _, warning := range backup.Warnings {
		if len(warning) > maxBackupWarningBytes {
			return 0, fmt.Errorf("backup warning is too long")
		}
		if !utf8.ValidString(warning) {
			return 0, fmt.Errorf("backup warning is not valid UTF-8")
		}
	}
	if backup.ServiceAccounts != nil {
		if err := validateServiceAccounts(backup.ServiceAccounts); err != nil {
			return 0, err
		}
	}

	aead, err := crypto.NewSecretAEAD(tokenKey)
	if err != nil {
		return 0, fmt.Errorf("backup encryption keys are unusable")
	}
	for _, key := range []string{"client_secret", "totp_secret"} {
		v, present := backupConfigString(backup.Config, key)
		if !present || v == "" {
			continue
		}
		if !crypto.IsEncryptedSecret(v) {
			return 0, fmt.Errorf("backup %s is stored in plaintext; refusing to import", key)
		}
		plain, err := decryptBackupSecret(aead, v, "config:"+key) // config.ConfigClientSecretBinding / ConfigTOTPSecretBinding
		if err != nil {
			return 0, fmt.Errorf("backup %s cannot be decrypted with the backup keys", key)
		}
		if key == "totp_secret" {
			n, err := crypto.TOTPSecretBytes(plain)
			if err != nil && strings.Contains(err.Error(), "too long") {
				// crypto caps decoding at 64 bytes, so an
				// oversized secret surfaces as a decode error;
				// name the cap instead of the floor. Such a
				// secret cannot verify either, so refusing it
				// in both directions loses nothing restorable.
				return 0, fmt.Errorf("backup totp_secret decodes to over the 64-byte maximum for an authenticator secret; re-enroll TOTP on the source server, export a fresh backup, and import that instead")
			}
			if err != nil || n < 16 {
				return 0, fmt.Errorf("backup totp_secret is not a valid base32 secret of at least 16 bytes")
			}
			if forImport && n > 64 {
				return 0, fmt.Errorf("backup totp_secret decodes to %d bytes, over the 64-byte maximum for an authenticator secret; re-enroll TOTP on the source server, export a fresh backup, and import that instead", n)
			}
			if !counterPresent {
				return 0, fmt.Errorf("backup config totp_last_counter is missing")
			}
		}
	}
	if v, present := backupConfigString(backup.Config, "totp_secret"); (!present || v == "") && counterPresent && totpCounter != 0 {
		return 0, fmt.Errorf("backup config totp_last_counter is set without a totp_secret")
	}

	seen := map[string]bool{}
	readable := 0
	for email, raw := range backup.Tokens {
		lower := strings.ToLower(config.TrimIdentifier(email))
		if !drive.ValidAccountEmail(lower) {
			return 0, fmt.Errorf("backup token record has an invalid account key")
		}
		if seen[lower] {
			return 0, fmt.Errorf("backup has duplicate token records for %s", lower)
		}
		seen[lower] = true
		// Unknown record fields are preserved verbatim through
		// export/import (forward compatibility); known fields are
		// type-checked strictly.
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil || len(fields) > 64 {
			return 0, fmt.Errorf("backup token record for %s is invalid", lower)
		}
		for _, fieldRaw := range fields {
			if len(fieldRaw) > 64<<10 {
				return 0, fmt.Errorf("backup token record for %s is invalid", lower)
			}
		}
		var rec drive.TokenRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return 0, fmt.Errorf("backup token record for %s is invalid: %w", lower, err)
		}
		if rec.RefreshToken == "" || !crypto.IsEncryptedSecret(rec.RefreshToken) {
			return 0, fmt.Errorf("backup token record for %s has no encrypted refresh token", lower)
		}
		refresh, err := decryptBackupSecret(aead, rec.RefreshToken, "drive:"+lower+":refresh_token")
		if err != nil || trimGrantToken(refresh) == "" {
			return 0, fmt.Errorf("backup token record for %s has no usable refresh token", lower)
		}
		// Padded grant tokens install trimmed (round 9): the
		// pool seeds trimmed, so a whitespace/FEFF-padded
		// restored token would evade the revoked-token
		// denylist (hashed trimmed) and Google revoke.
		// Reseal the trimmed form into the raw record, like
		// the client_id normalization below. client_secret
		// is never trimmed.
		trimmedFields := map[string]string{}
		if t := trimGrantToken(refresh); t != refresh {
			trimmedFields["refresh_token"] = t
		}
		for _, named := range []struct{ name, value string }{
			{"token", rec.Token}, {"client_secret", rec.ClientSecret},
		} {
			if named.value == "" {
				continue
			}
			if !crypto.IsEncryptedSecret(named.value) {
				return 0, fmt.Errorf("backup token record for %s stores a secret in plaintext", lower)
			}
			plain, err := decryptBackupSecret(aead, named.value, "drive:"+lower+":"+named.name)
			if err != nil {
				return 0, fmt.Errorf("backup token record for %s cannot be decrypted with the backup keys", lower)
			}
			if named.name == "token" {
				if t := trimGrantToken(plain); t != plain {
					trimmedFields["token"] = t
				}
			}
		}
		if len(trimmedFields) > 0 {
			for name, plain := range trimmedFields {
				sealed, serr := crypto.EncryptSecretBound(aead, plain, "drive:"+lower+":"+name)
				if serr != nil {
					return 0, fmt.Errorf("backup token record for %s cannot be normalized", lower)
				}
				rawSealed, _ := json.Marshal(sealed)
				fields[name] = rawSealed
			}
			rewritten, rerr := json.Marshal(fields)
			if rerr != nil {
				return 0, fmt.Errorf("backup token record for %s is invalid", lower)
			}
			backup.Tokens[email] = rewritten
		}
		// Record client_id is normalized and installed like the
		// config one: a leading-whitespace/FEFF value previously
		// passed the suffix check, was installed and sent to
		// Google verbatim, and a whitespace-only value counted
		// as set, blocking the config client_id fallback in the
		// pool. Whitespace-only clears to "" so the fallback
		// works. client_secret is a secret and is never trimmed.
		// Unknown record fields ride through untouched: only
		// the client_id entry of the raw object is rewritten.
		normalizedID := config.TrimIdentifier(rec.ClientID)
		if normalizedID != "" && !config.ValidGoogleClientID(normalizedID) {
			return 0, fmt.Errorf("backup token record for %s has an invalid client_id", lower)
		}
		if normalizedID != rec.ClientID {
			rawID, _ := json.Marshal(normalizedID)
			fields["client_id"] = rawID
			rewritten, err := json.Marshal(fields)
			if err != nil {
				return 0, fmt.Errorf("backup token record for %s is invalid", lower)
			}
			backup.Tokens[email] = rewritten
			rec.ClientID = normalizedID
		}
		if rec.TokenURI != "" && rec.TokenURI != "https://oauth2.googleapis.com/token" {
			return 0, fmt.Errorf("backup token record for %s has an invalid token_uri", lower)
		}
		hasDrive := false
		for _, scope := range rec.Scopes {
			// Scopes may be one space-joined string in older stores.
			for _, s := range strings.Fields(scope) {
				if s == driveScope {
					hasDrive = true
				} else {
					// Least privilege: a grant broader than the
					// one Drive scope this app requests must not
					// be installed (or exported) — a leaked
					// refresh token would carry the extra access.
					return 0, fmt.Errorf("backup token record for %s includes a non-Drive scope; reconnect the account to grant only Drive access", lower)
				}
			}
		}
		if !hasDrive {
			return 0, fmt.Errorf("backup token record for %s does not include the Drive scope", lower)
		}
		readable++
	}
	if readable != len(backup.Tokens) {
		return 0, fmt.Errorf("only %d of %d backup token records are readable", readable, len(backup.Tokens))
	}
	return backupSV, nil
}

// decryptBackupSecret opens a stored secret with each field
// binding (DecryptSecretBound falls back to legacy unbound/v1
// forms): backups sealed
// with field-bound AAD (crypto.EncryptSecretAAD, e.g.
// "config:totp_secret", "drive:<email>:refresh_token") must
// validate/restore exactly like unbound ones, while a ciphertext
// transplanted from another field still fails every binding.
// Reseal seals bound to the canonical account/field form.
func decryptBackupSecret(aead cipher.AEAD, stored string, bindings ...string) (string, error) {
	if len(bindings) == 0 {
		return crypto.DecryptSecret(aead, stored)
	}
	var err error
	for _, binding := range bindings {
		var plain string
		// DecryptSecretBound also opens legacy unbound/v1 forms.
		if plain, err = crypto.DecryptSecretBound(aead, stored, binding); err == nil {
			return plain, nil
		}
	}
	return "", err
}

// normalizeBackupTokens lowercases token record keys for installation.
func normalizeBackupTokens(tokens map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(tokens))
	for email, raw := range tokens {
		out[strings.ToLower(config.TrimIdentifier(email))] = raw
	}
	return out
}

// resealPreservedTokens prepares the existing token store for an
// import whose backup carries no token records (missing/null
// "tokens"): the existing accounts are preserved, never deleted.
// When the restored token key equals the current one the store is
// kept byte-for-byte (returned bytes nil). When it differs, every
// secret field is decrypted under the current key and re-sealed
// under the restored key — keeping the file verbatim would orphan
// every account the moment the restored config reloads. A field
// that cannot be decrypted under the current key was already
// unreadable; its ciphertext is preserved verbatim (plaintext
// siblings are still sealed) and counted in unreadable so the
// caller can warn. readable is the number of records that will be
// readable after the import, for post-load verification.
func resealPreservedTokens(prevTokens []byte, currentKey, backupKey string) (out []byte, readable, unreadable int, err error) {
	// Refuse duplicate/shadow keys at ANY depth instead of
	// letting the struct/map decode collapse an account or a
	// nested extra away: wrap the store as a backup "tokens"
	// object and run the same recursive raw-key scan import
	// uses. Trailing garbage is caught by the Unmarshal below.
	wrapped, werr := json.Marshal(map[string]json.RawMessage{"tokens": prevTokens})
	if werr != nil {
		return nil, 0, 0, fmt.Errorf("existing token store is corrupt: %w", werr)
	}
	if kerr := checkBackupRawKeys(wrapped); kerr != nil {
		return nil, 0, 0, fmt.Errorf("existing token store has duplicate or shadow keys (%v); fix oauth_tokens.json and import again", kerr)
	}
	var records map[string]drive.TokenRecord
	if uerr := json.Unmarshal(prevTokens, &records); uerr != nil {
		return nil, 0, 0, fmt.Errorf("existing token store is corrupt: %w", uerr)
	}
	if records == nil {
		return nil, 0, 0, fmt.Errorf("existing token store is corrupt: top level is not an object")
	}
	currentAEAD, cerr := crypto.NewSecretAEAD(currentKey)
	if cerr != nil {
		return nil, 0, 0, fmt.Errorf("current token encryption key is unusable")
	}
	backupAEAD, berr := crypto.NewSecretAEAD(backupKey)
	if berr != nil {
		return nil, 0, 0, fmt.Errorf("backup token encryption key is unusable")
	}
	normalized := make(map[string]drive.TokenRecord, len(records))
	for email, rec := range records {
		// Install under the canonical key (lowercase,
		// TrimIdentifier — FEFF/whitespace stripped) and seal
		// bound to that same form: a FEFF-edged store key kept
		// verbatim, with fields bound to the trimmed form,
		// could not be opened by the pool after the import.
		canonical := strings.ToLower(config.TrimIdentifier(email))
		if _, dup := normalized[canonical]; dup {
			return nil, 0, 0, fmt.Errorf("existing token store has duplicate records for %s after normalization; fix oauth_tokens.json and import again", canonical)
		}
		recordReadable := true
		for _, named := range []struct {
			name  string
			field *string
		}{
			{"token", &rec.Token}, {"refresh_token", &rec.RefreshToken},
			{"client_secret", &rec.ClientSecret},
		} {
			field := named.field
			v := *field
			if v == "" {
				continue
			}
			if crypto.IsEncryptedSecret(v) {
				plain, derr := decryptBackupSecret(currentAEAD, v,
					"drive:"+email+":"+named.name,
					"drive:"+strings.ToLower(strings.TrimSpace(email))+":"+named.name,
					"drive:"+canonical+":"+named.name)
				if derr != nil {
					recordReadable = false
					continue // preserve ciphertext verbatim
				}
				if currentKey != backupKey {
					sealed, eerr := crypto.EncryptSecretBound(backupAEAD, plain, "drive:"+canonical+":"+named.name)
					if eerr != nil {
						return nil, 0, 0, fmt.Errorf("re-sealing preserved account %s failed", email)
					}
					*field = sealed
				}
			} else if currentKey != backupKey {
				// Legacy plaintext: seal under the restored
				// key, field-bound like every other reseal —
				// never mint a fresh unbound ciphertext.
				sealed, eerr := crypto.EncryptSecretBound(backupAEAD, v, "drive:"+canonical+":"+named.name)
				if eerr != nil {
					return nil, 0, 0, fmt.Errorf("sealing preserved account %s failed", email)
				}
				*field = sealed
			}
		}
		if recordReadable {
			readable++
		} else {
			unreadable++
		}
		normalized[canonical] = rec
	}
	if currentKey == backupKey {
		return nil, readable, unreadable, nil
	}
	// Capped at the token store's own read cap: a preserved
	// record whose Extra values indent-expand past it could
	// never be read back by the pool, and the expansion must
	// not be allocated unbounded inside the import locks.
	out, merr := marshalIndentCapped(normalized, maxExportStateFileBytes-1)
	if merr != nil {
		if errors.Is(merr, errIndentedJSONTooLarge) {
			return nil, 0, 0, fmt.Errorf("existing token store would expand past %d bytes when re-sealed; shrink oauth_tokens.json and import again", maxExportStateFileBytes)
		}
		return nil, 0, 0, merr
	}
	return append(out, '\n'), readable, unreadable, nil
}

// importJournalBlocks reports whether a leftover import journal
// must refuse a new import: any journal file at all (prepared =
// interrupted import / failed rollback; committed = cleanup not
// finished), matching config.WriteImportJournal's
// ErrImportJournalExists refusal to overwrite it. Checking here,
// before step-up, avoids burning a TOTP code on an import that
// cannot start. Callers hold the config+token locks, the same
// locks under which journals are written, so the check cannot
// race another import.
func importJournalBlocks(cfg *config.Config) bool {
	_, err := os.Lstat(config.ImportJournalPath(cfg.ConfigPath()))
	return err == nil || !os.IsNotExist(err)
}

// importJournalMarkerPresent reports whether the committed
// marker exists beside the journal: with the marker durable,
// startup recovery only cleans up and never rolls back, so a
// leftover journal+marker is a cleanup note, not a mutation
// lockout (prepared journal without marker is the lockout).
func importJournalMarkerPresent(cfg *config.Config) bool {
	// Durable-verified, not mere existence: a marker whose
	// directory entry was never fsynced can vanish in a crash
	// while the prepared journal survives, so classifying it
	// as cleanup-only would allow mutations a rollback then
	// undoes.
	return config.ImportJournalMarkerDurable(cfg.ConfigPath())
}

// maxImportJournalSnapshotBytes mirrors config's unexported
// maxImportJournalBytes (the recovery read cap): the journal
// holds the pre-import snapshot base64-encoded under it.
const maxImportJournalSnapshotBytes = 64 << 20

// statStateFileSize returns path's size for the import snapshot
// estimate: 0 for a missing or non-regular file (the capped
// read that follows surfaces the real refusal) or a stat error.
func statStateFileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return 0
	}
	return info.Size()
}

// importJournalSnapshotLowerBound is a lower bound on the
// marshaled import journal for a snapshot of the given sizes:
// base64 of each payload plus the path strings and fixed
// overhead. Rejecting only when even the lower bound exceeds
// the journal cap means the precheck never refuses an import
// ValidateImportJournal would have accepted; near-boundary
// cases fall through to that exact check after the reads.
func importJournalSnapshotLowerBound(cfg *config.Config, tokensPath string, configSize, tokensSize int64, sas map[string][]byte) int64 {
	b64 := func(n int64) int64 {
		if n <= 0 {
			return 0
		}
		return (n + 2) / 3 * 4
	}
	total := int64(64) + int64(len(cfg.ConfigPath())) + int64(len(tokensPath)) +
		int64(len(cfg.CredentialsDir())) + b64(configSize) + b64(tokensSize)
	for name, data := range sas {
		total += int64(len(name)) + 2 + b64(int64(len(data)))
	}
	return total
}

// ImportBackup handles POST /api/admin/backup. The config+token locks
// are taken first and step-up is verified inside them against the
// CURRENT credentials, so no settings/TOTP change or token mutation
// (connect/delete/refresh) can interleave with validation or the
// replacement. The backup is validated completely (decryptability
// with its own keys, service accounts, strict trial config load that
// mints nothing) before anything on disk is touched. Before the
// first mutation import writes a crash journal holding the exact
// pre-import config/token/service-account bytes plus .bak copies
// of all three; any failure after the first write rolls config,
// tokens and service accounts back to their exact previous bytes —
// rollback restores and reloads the previous config BEFORE the token
// store, and writes token bytes verbatim, so old tokens are never
// re-sealed under the imported key. If the process dies mid-import
// instead, startup recovery rolls back from the journal (see
// config.ImportJournal); a verified import marks the journal
// committed and deletes journal + .bak copies (they hold secrets
// and must not linger). On success the session version
// becomes max(current, backup)+1 so JWTs from before the restore —
// including ones the backup itself would resurrect — stay dead (at
// the version bound the secret key is rotated instead), and the
// admin signs in again with the restored credentials.
func ImportBackup(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Prepared-journal pending blocks import explicitly,
		// before the body is even read: the in-memory flag is
		// authoritative even when the journal file itself is
		// already gone (marker-only / clear-failed states).
		if journalPendingBlock(cfg, w) {
			return
		}
		// Idle + total body-read deadlines (round 18, see
		// body.go): a stalled or trickling import must not hold
		// the handler and its backup-limiter slot indefinitely,
		// while a slow-but-steady 5 MiB upload still completes.
		data, err := readBodyWithDeadlines(w, r, maxBackupBytes+1,
			backupImportIdleTimeout, backupImportTotalTimeout)
		if err != nil || len(data) > maxBackupBytes {
			writeErr(w, http.StatusBadRequest, "Backup file is too large or unreadable.")
			return
		}
		// Encrypted envelope: passphrase from the
		// X-Backup-Passphrase-B64 header (the body stays the raw
		// backup file, exactly like plaintext import; step-up
		// proof likewise comes from headers for an envelope,
		// which has no step_up_* fields). Only the envelope
		// HEADER is parsed here: the argon2 derivation is
		// expensive (up to 256 MiB / seconds), so it runs only
		// after step-up proof inside the locks below, capped by
		// backupArgon2Sem — a session holder without step-up
		// proof must not be able to burn KDF work at will.
		// Plaintext backups import exactly as before.
		// Single-pass envelope detection: try the full header
		// parse first (it also decodes the ciphertext once);
		// only a parse failure pays the format-marker probe
		// that distinguishes a malformed envelope from a
		// plaintext backup. The old order probed (full JSON
		// scan) and then parsed again.
		parsedEnv, envParseErr := parseBackupEnvelopeHeader(data)
		encrypted := envParseErr == nil || isEncryptedBackupEnvelope(data)
		envelopePassphrase := ""
		var parsedEnvelope *backupEnvelope
		var backup backupFile
		// decodeBackup runs the raw-key check and strict decode
		// shared by both paths. Raw key check BEFORE Decode:
		// decoding into the struct of maps would already have
		// collapsed duplicate (or U+FFFD-repaired) top-level and
		// config/tokens/service_accounts keys — and, inside token
		// records, service-account credentials and the config
		// object, duplicate/case-variant secret keys validation
		// would never see (round 24) — and no later check on the
		// decoded value could tell an entry was dropped.
		decodeBackup := func(raw []byte) bool {
			if err := checkBackupRawKeys(raw); err != nil {
				writeErr(w, http.StatusBadRequest, "Invalid backup: "+err.Error()+".")
				return false
			}
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&backup); err != nil {
				writeErr(w, http.StatusBadRequest, "Backup file is not valid JSON.")
				return false
			}
			// dec.More() misses trailing "]"/"}" garbage after a
			// complete top-level object; require EOF instead.
			if _, err := dec.Token(); err != io.EOF {
				writeErr(w, http.StatusBadRequest, "Backup file is not valid JSON.")
				return false
			}
			return true
		}
		var proof stepUpProof
		haveProof := false
		weakEnvelopeKDF := false
		if encrypted {
			passphrase, passphrasePresent, passphraseValid := backupPassphraseFromHeader(r)
			if passphrasePresent && !passphraseValid {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{
					"detail": "Backup passphrase header is not valid base64. Nothing was changed.",
					"code":   "backup_passphrase_invalid",
				})
				return
			}
			if passphrase == "" {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{
					"detail": "This backup is passphrase-encrypted. Provide the backup passphrase and import again. Nothing was changed.",
					"code":   "backup_passphrase_required",
				})
				return
			}
			if backupPassphraseTooLong(passphrase) {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{
					"detail": fmt.Sprintf("Backup passphrase is too long (maximum %d characters). Nothing was changed.", maxBackupPassphraseRunes),
					"code":   "backup_passphrase_too_long",
				})
				return
			}
			// Duplicate keys in the envelope itself are refused
			// before step-up/decryption, like plaintext backups,
			// and the header is bounds-checked so a malformed
			// envelope burns no TOTP code.
			if err := checkBackupRawKeys(data); err != nil {
				writeErr(w, http.StatusBadRequest, "Invalid backup: "+err.Error()+".")
				return
			}
			env, herr := parsedEnv, envParseErr
			if herr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{
					"detail": "Could not decrypt this backup: wrong passphrase or corrupted file. Nothing was changed.",
					"code":   "backup_decryption_failed",
				})
				return
			}
			envelopePassphrase = passphrase
			parsedEnvelope = env
		} else if !decodeBackup(data) {
			return
		}

		if encrypted {
			// Journal pre-check (best-effort, unlocked; rechecked
			// under the locks below) so a leftover journal does
			// not cost an argon2 derivation.
			if importJournalBlocks(cfg) {
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": "A previous backup import was interrupted and its recovery journal is still present. Restart the server to run journal recovery, then import again. Nothing was changed.",
					"code":   "import_journal_pending",
				})
				return
			}
			// Step-up proof (deferred TOTP consumption) gates the
			// derivation: a session holder without both factors
			// must not burn KDF work, and a wrong passphrase must
			// not burn the one-time code. Decryption runs OUTSIDE
			// the config/token locks; the authoritative proof is
			// re-verified inside the locks below before anything
			// is validated against live state or mutated.
			p, ok := verifyStepUpDeferred(cfg, w, r, nil, stepUpBoth)
			if !ok {
				return
			}
			proof, haveProof = p, true
			release, ok := acquireBackupArgon2KDF(cfg, r, parsedEnvelope.KDF.Time, parsedEnvelope.KDF.MemoryKiB, parsedEnvelope.KDF.Parallelism)
			if !ok {
				writeBackupBusy(w)
				return
			}
			plaintext, derr := decryptParsedBackupEnvelopeContext(r.Context(), parsedEnvelope, envelopePassphrase, release)
			if errors.Is(derr, errBackupDerivationAbandoned) {
				// Client disconnected mid-derivation; the
				// background goroutine releases the slot when
				// the work actually finishes, and no second
				// passphrase form was started.
				return
			}
			release()
			if derr != nil && r.Context().Err() != nil {
				return
			}
			if derr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{
					"detail": "Could not decrypt this backup: wrong passphrase or corrupted file. Nothing was changed.",
					"code":   "backup_decryption_failed",
				})
				return
			}
			if parsedEnvelope.weakKDFParams() {
				// The envelope decrypted, but its KDF parameters
				// are weaker than a fresh export's: it offered
				// less offline-guessing resistance while it
				// existed. Warn in the log, on the response
				// header, and in the success warnings; the
				// import itself proceeds.
				weakEnvelopeKDF = true
				log.Printf("backup: imported encrypted backup uses weak KDF parameters (argon2id time=%d memory_kib=%d parallelism=%d; fresh exports use time=%d memory_kib=%d parallelism=%d) — re-export with a strong passphrase and destroy the old file",
					parsedEnvelope.KDF.Time, parsedEnvelope.KDF.MemoryKiB, parsedEnvelope.KDF.Parallelism,
					backupKDFTime, backupKDFMemoryKiB, backupKDFParallelism)
				w.Header().Set(backupKDFWarningHeader, backupKDFWarningValue)
			}
			if !decodeBackup(plaintext) {
				return
			}
		}
		if !haveProof {
			// Plaintext import: same single snapshot proof,
			// verified before the locks from the backup's
			// step_up_* fields / headers.
			p, ok := verifyStepUpDeferred(cfg, w, r, map[string]string{
				"step_up_password": backup.StepUpPassword,
				"step_up_totp":     backup.StepUpTOTP,
			}, stepUpBoth)
			if !ok {
				return
			}
			proof, haveProof = p, true
		}
		// accountGrantMu first (lock order grantMu ->
		// writeMu -> tokenMu, as in DeleteAccount/callback):
		// installing restored tokens while a delete revoke
		// is in flight could restore the very token being
		// revoked, under a successful import.
		unlockGrant, grantOK := lockAccountGrantMuContext(r.Context())
		if !grantOK {
			writeBackupBusy(w)
			return
		}
		unlockWrites, lockErr := cfg.LockWritesContext(r.Context())
		if lockErr != nil {
			unlockGrant()
			writeBackupBusy(w)
			return
		}
		unlockTokens, lockErr := cfg.LockTokensContext(r.Context())
		if lockErr != nil {
			unlockWrites()
			unlockGrant()
			writeBackupBusy(w)
			return
		}
		// Released explicitly before the success response is
		// written (a slow client must not hold grantMu /
		// writeMu / tokenMu for the write deadline); the
		// deferred call covers every refusal path.
		var releaseOnce sync.Once
		releaseLocks := func() {
			releaseOnce.Do(func() {
				unlockTokens()
				unlockWrites()
				unlockGrant()
			})
		}
		defer releaseLocks()
		// Pool loads inside the import must not deadlock on the token
		// lock this handler already holds.
		loadCtx := config.WithTokenLockHeld(r.Context())

		// A leftover prepared import journal means a previous
		// import was interrupted (or its rollback failed): the
		// on-disk state may be a mix only startup recovery may
		// resolve. Refuse before step-up (no TOTP burn) and
		// before overwriting the journal with a new snapshot.
		// The in-memory pending flag is checked too: it can be
		// latched with no journal file left to see.
		if cfg.JournalPending() || importJournalBlocks(cfg) {
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"detail": "A previous backup import was interrupted and its recovery journal is still present. Restart the server to run journal recovery, then import again. Nothing was changed.",
				"code":   "import_journal_pending",
			})
			return
		}

		// The single snapshot proof is confirmed inside the
		// locks — journal state, session revocation/expiry and
		// must-change rechecked after the unlocked decrypt
		// phase, credential generation unchanged — instead of
		// a second bcrypt verify. TOTP consumption stays
		// deferred until every predictable refusal (fingerprint,
		// validation, env preflight, trial load) has passed and
		// the journal is about to be written.
		if !proof.checkGenerationLocked(cfg, w, r) ||
			!requireBackupSessionStillValid(cfg, w, r) {
			return
		}
		totpCounter, consumeTOTP, totpSecretHash := proof.counter, proof.consume, proof.secretHash
		// Fingerprint preflight: if the config changed semantically
		// on disk behind the server's back, importing would silently
		// overwrite that change (and rollback would restore the
		// pre-import bytes over it too). Refuse before touching
		// anything; restart loads the external change deliberately.
		if err := cfg.VerifyConfigFileUnchanged(); err != nil {
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"detail": "Backup import refused: " + err.Error() + " Nothing was changed.",
				"code":   "config_changed_on_disk",
			})
			return
		}
		if backup.Version != 1 || backup.Config == nil {
			writeErr(w, http.StatusBadRequest, "Unsupported backup format.")
			return
		}
		tokensMissing := backup.Tokens == nil
		if tokensMissing {
			backup.Tokens = map[string]json.RawMessage{}
		}
		backupSV, err := validateBackupForImport(&backup, cfg)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Invalid backup: "+err.Error()+".")
			return
		}
		backup.Tokens = normalizeBackupTokens(backup.Tokens)
		// Revoked-grant denylist (round 8): this import queued
		// behind a DeleteAccount revoke on accountGrantMu and
		// may be about to install the very grant that revoke
		// just killed at Google. The import still proceeds
		// (the operator asked for this restore), but never
		// silently: the affected accounts are named in the
		// success warnings so they can be reconnected.
		revokedGrantAccounts := backupRevokedGrantAccounts(&backup)

		// Preflight against the LIVE environment, before anything on
		// disk is touched:
		//   - an env token key that differs from the backup's key
		//     would make every restored token undecryptable the
		//     moment the config reloads (env wins over the file), so
		//     refuse now instead of discovering it mid-replacement
		//     and rolling back;
		//   - env-locked settings keep their effective env values
		//     after the restore, which must be warned, not silent;
		//   - a backup service-account filename colliding with an
		//     existing non-service-account file would destroy that
		//     file (rollback only captures service accounts), so
		//     refuse and let the operator rename/remove it first.
		if cfg.TokenKeyFromEnv() {
			backupTokenKey, _ := backupConfigString(backup.Config, "token_encryption_key")
			if backupTokenKey != cfg.TokenKey() {
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": "The TOKEN_ENCRYPTION_KEY environment variable does not match the backup's token encryption key, so the restored accounts would be undecryptable. Unset TOKEN_ENCRYPTION_KEY (or set it to the backup's key) and import again. Nothing was changed.",
					"code":   "env_token_key_mismatch",
				})
				return
			}
		}
		if backup.ServiceAccounts != nil {
			saFiles := make(map[string][]byte, len(backup.ServiceAccounts))
			for name, raw := range backup.ServiceAccounts {
				saFiles[name] = []byte(raw)
			}
			collision, cerr := serviceAccountCollision(cfg.CredentialsDir(), saFiles)
			if cerr != nil {
				if errors.Is(cerr, errServiceAccountAggregateTooLarge) {
					writeJSON(w, http.StatusConflict, map[string]interface{}{
						"detail": "Backup import refused: " + strings.TrimPrefix(cerr.Error(), errServiceAccountAggregateTooLarge.Error()+": ") + ". Nothing was changed.",
						"code":   "service_accounts_too_large",
					})
					return
				}
				writeBackup500(w, "checking existing service accounts before import", cerr)
				return
			}
			if collision != "" {
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": "Credentials file " + collision + " already exists (possibly under a different letter case or Unicode normalization) and is not a service account, and the backup contains a service account with the same filename. Rename or remove the existing file and import again. Nothing was changed.",
					"code":   "service_account_collision",
				})
				return
			}
		}
		warnings := append([]string{}, backup.Warnings...)
		if weakEnvelopeKDF {
			warnings = append(warnings, "this backup was encrypted with weaker-than-current KDF parameters, so it offered less protection against passphrase guessing while it existed; re-export a fresh encrypted backup and destroy the old file")
		}
		if len(revokedGrantAccounts) > 0 {
			warnings = append(warnings, "this backup contains OAuth grant(s) for "+strings.Join(revokedGrantAccounts, ", ")+" that were revoked moments ago when the account was deleted; those grants are dead at Google and the account(s) will need to be reconnected")
		}
		if locked := cfg.EnvLockedKeys(); len(locked) > 0 {
			warnings = append(warnings, "settings overridden by environment variables keep their effective environment values after the restore (the backup's values for them do not take effect until the variables are unset): "+strings.Join(locked, ", "))
		}
		currentSV := cfg.SessionVersion()
		targetSV := backupSV
		if currentSV > targetSV {
			targetSV = currentSV
		}
		if targetSV >= config.MaxSessionVersion {
			// max+1 would exceed the loader bound and brick the next
			// startup. Rotate the restored secret_key instead: every
			// pre-restore and backup-resurrected JWT dies with the
			// key, and the version restarts at 1.
			b := make([]byte, 32)
			if _, err := rand.Read(b); err != nil {
				writeBackup500(w, "rotating session key during import", err)
				return
			}
			secretJSON, _ := json.Marshal(hex.EncodeToString(b))
			backup.Config["secret_key"] = secretJSON
			targetSV = 1
			warnings = append(warnings, "session version was at its maximum; the session signing key was rotated and all sessions were revoked")
		} else {
			targetSV++
		}
		if backup.ServiceAccounts == nil {
			warnings = append(warnings, "this backup contains no service accounts (older backup format); existing service-account files were kept")
		}
		if tokensMissing {
			warnings = append(warnings, "this backup contains no token records (older backup format); existing OAuth accounts were kept")
		}
		// Install the target session version INTO the restored
		// config before it is written/reloaded — never after.
		// Reloading first and bumping afterwards leaves a window
		// where the backup's secret_key + session_version are live
		// and every session the backup would resurrect (and every
		// pre-restore session under a shared key) authenticates.
		svJSON, _ := json.Marshal(targetSV)
		backup.Config["session_version"] = svJSON
		// Same TOTP secret restored: the replay counter must never
		// go backwards, or codes consumed since the backup (the
		// step-up code for this very import included) replay.
		// Install max(current, backup) pre-reload, like the
		// session version. A different secret keeps the backup's
		// own counter.
		if curSecret, curCounter := cfg.TOTPState(); curSecret != "" {
			if enc, present := backupConfigString(backup.Config, "totp_secret"); present && enc != "" {
				backupTokenKey, _ := backupConfigString(backup.Config, "token_encryption_key")
				if aead, aerr := crypto.NewSecretAEAD(backupTokenKey); aerr == nil {
					if plain, derr := decryptBackupSecret(aead, enc, config.ConfigTOTPSecretBinding); derr == nil && plain == curSecret {
						backupCounter, _, _ := backupConfigInt(backup.Config, "totp_last_counter", 1<<62)
						// The deferred step-up counter is consumed
						// just before the journal write; count it
						// as current so the consumed code cannot
						// replay after the import.
						if consumeTOTP && totpCounter > curCounter {
							curCounter = totpCounter
						}
						if curCounter > backupCounter {
							counterJSON, _ := json.Marshal(curCounter)
							backup.Config["totp_last_counter"] = counterJSON
						}
					}
				}
			}
		}

		// Capped at the state-file read cap: the backup body is
		// at most maxBackupBytes, but a deeply nested raw value
		// indent-expands quadratically, and an installed file
		// past the cap could never be read back or exported.
		configJSON, err := marshalIndentCapped(backup.Config, maxExportStateFileBytes-1)
		if err != nil {
			if errors.Is(err, errIndentedJSONTooLarge) {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("Backup config would expand past %d bytes when restored; remove oversized or deeply nested values and import again. Nothing was changed.", maxExportStateFileBytes))
			} else {
				writeErr(w, http.StatusBadRequest, "Backup config is invalid.")
			}
			return
		}
		configJSON = append(configJSON, '\n')
		tokensJSON, err := marshalIndentCapped(backup.Tokens, maxExportStateFileBytes-1)
		if err != nil {
			if errors.Is(err, errIndentedJSONTooLarge) {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("Backup token store would expand past %d bytes when restored; remove oversized or deeply nested values and import again. Nothing was changed.", maxExportStateFileBytes))
			} else {
				writeErr(w, http.StatusBadRequest, "Backup token store is invalid.")
			}
			return
		}
		tokensJSON = append(tokensJSON, '\n')

		// Trial-load the restored config from a unique temp file in the
		// same directory, so a config that would fail startup is
		// rejected while the live files are still untouched. LoadStrict
		// mints no keys and writes nothing.
		tmpFile, err := os.CreateTemp(filepath.Dir(cfg.ConfigPath()), ".import-check-*")
		if err != nil {
			writeBackup500(w, "staging restored config", err)
			return
		}
		tmpConfig := tmpFile.Name()
		// Durable removal: the trial file holds the restored
		// config's secrets and must not be resurrected by a crash.
		defer func() { _ = removeAndSyncDir(tmpConfig) }()
		if _, err := tmpFile.Write(configJSON); err != nil {
			tmpFile.Close()
			writeBackup500(w, "staging restored config", err)
			return
		}
		if err := tmpFile.Close(); err != nil {
			writeBackup500(w, "staging restored config", err)
			return
		}
		if _, err := config.LoadStrict(tmpConfig); err != nil {
			writeErr(w, http.StatusBadRequest, "Restored config failed validation: "+err.Error())
			return
		}

		tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
		// Stat-capped reads: the journal holds these bytes
		// base64 under a 64 MiB cap, so a state file past
		// ~48 MiB can never be snapshotted — refuse by stat
		// (409, naming the file) instead of slurping it inside
		// the locks and failing journal validation after. The
		// per-file caps alone still allowed ~128 MiB of snapshot
		// reads (48+48+32) for a journal that could never fit,
		// so the aggregate is estimated from stat first and
		// refused before the config/token bytes are read; the
		// service-account snapshot (itself stat-aggregate-capped
		// inside readServiceAccounts) is read before them so its
		// exact size joins the estimate, and skipped entirely
		// when the backup does not manage service accounts —
		// an unmanaged import must not fail on, or pay for, a
		// snapshot recovery would never restore.
		const maxPrevStateFileBytes = 48 << 20
		journalSnapshotTooLarge := func(estimate int64) {
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"detail": fmt.Sprintf("Backup import refused: the current config, token store and service accounts would total at least %d bytes base64-encoded in the recovery journal, over the %d-byte journal cap; remove service accounts or shrink the token store/config and import again. Nothing was changed.", estimate, maxImportJournalSnapshotBytes),
				"code":   "import_journal_too_large",
			})
		}
		var prevSAs map[string][]byte
		readPrevSAs := func() bool {
			if backup.ServiceAccounts == nil || prevSAs != nil {
				return true
			}
			sas, _, prevSAErr := readServiceAccounts(cfg.CredentialsDir())
			if prevSAErr != nil {
				if errors.Is(prevSAErr, errServiceAccountAggregateTooLarge) {
					writeJSON(w, http.StatusConflict, map[string]interface{}{
						"detail": "Backup import refused: " + strings.TrimPrefix(prevSAErr.Error(), errServiceAccountAggregateTooLarge.Error()+": ") + ". Nothing was changed.",
						"code":   "service_accounts_too_large",
					})
					return false
				}
				writeBackup500(w, "reading current service accounts before import", prevSAErr)
				return false
			}
			prevSAs = sas
			return true
		}
		configStatSize := statStateFileSize(cfg.ConfigPath())
		tokensStatSize := statStateFileSize(tokensPath)
		// A single file past the per-file cap keeps its specific
		// state_file_too_large refusal from the capped read
		// below (which refuses by fstat, without reading), so the
		// aggregate precheck only runs when both files are
		// individually snapshot-able.
		if configStatSize <= maxPrevStateFileBytes && tokensStatSize <= maxPrevStateFileBytes {
			if estimate := importJournalSnapshotLowerBound(cfg, tokensPath, configStatSize, tokensStatSize, nil); estimate > maxImportJournalSnapshotBytes {
				journalSnapshotTooLarge(estimate)
				return
			}
			if !readPrevSAs() {
				return
			}
			if estimate := importJournalSnapshotLowerBound(cfg, tokensPath, configStatSize, tokensStatSize, prevSAs); estimate > maxImportJournalSnapshotBytes {
				journalSnapshotTooLarge(estimate)
				return
			}
		}
		prevConfig, prevConfigErr := readStateFileCapped(cfg.ConfigPath(), maxPrevStateFileBytes)
		if prevConfigErr != nil && !os.IsNotExist(prevConfigErr) {
			// Never proceed (and never delete the live file in a
			// rollback) when the previous state cannot be captured.
			if errors.Is(prevConfigErr, errStateFileTooLarge) || errors.Is(prevConfigErr, errStateFileNotRegular) {
				code := "state_file_too_large"
				if errors.Is(prevConfigErr, errStateFileNotRegular) {
					code = "state_file_not_regular"
				}
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": "Backup import refused: " + trimStateFileSentinel(prevConfigErr) + ". Nothing was changed.",
					"code":   code,
				})
				return
			}
			writeBackup500(w, "reading current config before import", prevConfigErr)
			return
		}
		prevTokens, prevTokensErr := readStateFileCapped(tokensPath, maxPrevStateFileBytes)
		if prevTokensErr != nil && !os.IsNotExist(prevTokensErr) {
			if errors.Is(prevTokensErr, errStateFileTooLarge) || errors.Is(prevTokensErr, errStateFileNotRegular) {
				code := "state_file_too_large"
				if errors.Is(prevTokensErr, errStateFileNotRegular) {
					code = "state_file_not_regular"
				}
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": "Backup import refused: " + trimStateFileSentinel(prevTokensErr) + ". Nothing was changed.",
					"code":   code,
				})
				return
			}
			writeBackup500(w, "reading current token store before import", prevTokensErr)
			return
		}
		// Reached with prevSAs still unread only when a state
		// file was over the per-file cap at stat time but shrank
		// before its read; snapshot and aggregate-check now.
		if !readPrevSAs() {
			return
		}
		if estimate := importJournalSnapshotLowerBound(cfg, tokensPath, int64(len(prevConfig)), int64(len(prevTokens)), prevSAs); estimate > maxImportJournalSnapshotBytes {
			journalSnapshotTooLarge(estimate)
			return
		}
		// Missing/null tokens: preserve the existing accounts
		// (see resealPreservedTokens) instead of installing an
		// empty store. Prepared here, before anything is touched,
		// so a corrupt existing store refuses the import loudly
		// rather than being silently deleted.
		expectedAccounts := len(backup.Tokens)
		writeTokens := true
		if tokensMissing {
			writeTokens = false
			expectedAccounts = 0
			if prevTokensErr == nil {
				backupTokenKey, _ := backupConfigString(backup.Config, "token_encryption_key")
				resealed, readable, unreadable, rerr := resealPreservedTokens(prevTokens, cfg.TokenKey(), backupTokenKey)
				if rerr != nil {
					writeJSON(w, http.StatusConflict, map[string]interface{}{
						"detail": "Backup import refused: " + rerr.Error() + ". Nothing was changed.",
						"code":   "existing_tokens_unpreservable",
					})
					return
				}
				expectedAccounts = readable
				if unreadable > 0 {
					warnings = append(warnings, fmt.Sprintf("%d existing OAuth account record(s) could not be decrypted with the current token key and were preserved unreadable", unreadable))
				}
				if resealed != nil {
					tokensJSON = resealed
					writeTokens = true
				}
			}
		}

		// Crash journal snapshot, built before the TOTP consume
		// so it can be FULLY validated first: every predictable
		// journal refusal — oversized snapshot, folded-duplicate
		// or non-UTF-8 service-account filenames in the current
		// state, an empty config/token store, a non-service-
		// account payload — is a 409 naming the problem file
		// that must not burn the one-time code.
		// WriteImportJournal re-validates as the backstop after
		// the post-consume refresh.
		journal := &config.ImportJournal{
			ConfigPath:             cfg.ConfigPath(),
			ConfigExists:           prevConfigErr == nil,
			Config:                 prevConfig,
			TokensPath:             tokensPath,
			TokensExists:           prevTokensErr == nil,
			Tokens:                 prevTokens,
			CredentialsDir:         cfg.CredentialsDir(),
			ServiceAccountsManaged: backup.ServiceAccounts != nil,
		}
		if journal.ServiceAccountsManaged {
			// Unmanaged (old-format backup): existing service
			// accounts are never touched, and the journal must
			// not carry a snapshot recovery would restore.
			journal.ServiceAccounts = prevSAs
		}
		if err := config.ValidateImportJournal(journal); err != nil {
			code := "import_journal_invalid"
			if errors.Is(err, config.ErrImportJournalTooLarge) {
				code = "import_journal_too_large"
			}
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"detail": "Backup import refused: " + err.Error() + ". Nothing was changed.",
				"code":   code,
			})
			return
		}
		// Every predictable refusal has passed; consume the
		// deferred TOTP code now, immediately before the first
		// mutation (the journal write).
		if !consumeDeferredStepUp(cfg, w, r, totpCounter, consumeTOTP, totpSecretHash) {
			return
		}
		if consumeTOTP {
			// The consume just persisted the replay counter;
			// the journal/rollback snapshot must contain that
			// post-consume config, or a rollback (in-process
			// or startup recovery) would restore the
			// pre-consume counter and the step-up code could
			// replay within its validity window.
			if fresh, ferr := readStateFileCapped(cfg.ConfigPath(), maxPrevStateFileBytes); ferr == nil {
				if len(fresh) == 0 {
					// The one journal field the refresh can
					// invalidate (full validation already ran
					// pre-consume on the other fields).
					writeJSON(w, http.StatusConflict, map[string]interface{}{
						"detail": "Backup import refused: the current config file \"" + filepath.Base(cfg.ConfigPath()) + "\" is empty (0 bytes), so it cannot be snapshotted for import rollback; restore it from a backup and import again. Nothing was changed.",
						"code":   "import_journal_invalid",
					})
					return
				}
				prevConfig, prevConfigErr = fresh, nil
				journal.Config, journal.ConfigExists = prevConfig, true
			} else if errors.Is(ferr, errStateFileTooLarge) || errors.Is(ferr, errStateFileNotRegular) {
				code := "state_file_too_large"
				if errors.Is(ferr, errStateFileNotRegular) {
					code = "state_file_not_regular"
				}
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": "Backup import refused: " + trimStateFileSentinel(ferr) + ". Nothing was changed.",
					"code":   code,
				})
				return
			} else if !os.IsNotExist(ferr) {
				writeBackup500(w, "re-reading current config before import", ferr)
				return
			}
		}
		// Crash journal FIRST, before any mutation (and before
		// the .bak copies, so a crash while writing those is
		// also recovered): it snapshots the exact pre-import
		// config, token store and service-account set. If it
		// cannot be written, abort with nothing touched.
		if err := config.WriteImportJournal(journal); err != nil {
			if errors.Is(err, config.ErrImportJournalTooLarge) {
				// Backstop for the pre-consume size precheck
				// (the post-consume config refresh crossed the
				// cap): nothing was written or changed.
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": "Backup import refused: " + err.Error() + ". Nothing was changed.",
					"code":   "import_journal_too_large",
				})
				return
			}
			if errors.Is(err, config.ErrImportJournalExists) {
				// A committed journal+marker left by an earlier
				// import only needs cleanup (startup recovery
				// will not roll anything back): note it, but do
				// not lock out mutations. A prepared journal
				// (including journal-landed-but-directory-fsync-
				// failed) rolls back at restart, so mutations
				// block until then.
				if importJournalMarkerPresent(cfg) {
					cfg.MarkJournalCleanupPending()
					writeJSON(w, http.StatusConflict, map[string]interface{}{
						"detail": "A previous backup import completed but its recovery journal cleanup is still pending. Restart the server to finish cleanup, then import again. Nothing was changed.",
						"code":   "import_journal_cleanup_pending",
					})
					return
				}
				cfg.MarkJournalPending()
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": "A previous backup import was interrupted and its recovery journal is still present. Restart the server to run journal recovery, then import again. Nothing was changed. WARNING: configuration changes are blocked until the server is restarted.",
					"code":   "import_journal_pending",
				})
				return
			}
			if _, serr := os.Lstat(config.ImportJournalPath(cfg.ConfigPath())); serr == nil {
				if importJournalMarkerPresent(cfg) {
					cfg.MarkJournalCleanupPending()
				} else {
					cfg.MarkJournalPending()
				}
			}
			writeBackup500(w, "writing backup import journal", err)
			return
		}
		// .bak copies of everything being replaced — config,
		// token store and each previous service account — for
		// manual recovery. Abort before mutating if any cannot
		// be written, cleaning up journal + partial .bak set.
		var bakPaths []string
		removeBakCopies := func() {
			for _, bak := range bakPaths {
				if err := removeAndSyncDir(bak); err != nil {
					log.Printf("backup: removing %s: %s (it contains secrets; remove it manually)", logRef(bak), logErrStatus(err))
				}
			}
		}
		writeBak := func(path string, data []byte) bool {
			if err := writeFileAtomic(path+".bak", data); err != nil {
				removeBakCopies()
				if markerPresent, cerr := journal.ClearState(); cerr != nil {
					log.Printf("backup: clearing import journal after .bak failure: %s", logErrStatus(cerr))
					if markerPresent {
						cfg.MarkJournalCleanupPending()
						writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
							"detail": "Backup import failed before anything was changed, and its recovery journal cleanup is pending. Restart the server to finish cleanup before importing again. Check the server log for details.",
							"code":   "import_journal_cleanup_pending",
						})
						return false
					}
					cfg.MarkJournalPending()
					writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
						"detail": "Backup import failed before anything was changed, but its recovery journal could not be removed. WARNING: restart the server to run journal recovery before making any configuration changes; changes are blocked until then. Check the server log for details.",
						"code":   "import_journal_pending",
					})
					return false
				}
				writeBackup500(w, "writing .bak copy of "+filepath.Base(path), err)
				return false
			}
			bakPaths = append(bakPaths, path+".bak")
			return true
		}
		if prevConfigErr == nil && !writeBak(cfg.ConfigPath(), prevConfig) {
			return
		}
		if prevTokensErr == nil && !writeBak(tokensPath, prevTokens) {
			return
		}
		if backup.ServiceAccounts != nil {
			saNames := make([]string, 0, len(prevSAs))
			for name := range prevSAs {
				saNames = append(saNames, name)
			}
			sort.Strings(saNames)
			for _, name := range saNames {
				if !writeBak(filepath.Join(cfg.CredentialsDir(), name), prevSAs[name]) {
					return
				}
			}
		}

		rollback := func() error {
			var errs []error
			// Config first, reloaded, so the live keys are the
			// previous ones again before any token bytes move; the
			// token store is then restored byte-for-byte, never
			// re-sealed under the imported key.
			if prevConfigErr == nil {
				if err := writeFileAtomic(cfg.ConfigPath(), prevConfig); err != nil {
					errs = append(errs, fmt.Errorf("restoring config file: %w", err))
				}
			} else if err := removeAndSyncDir(cfg.ConfigPath()); err != nil {
				errs = append(errs, fmt.Errorf("removing imported config file: %w", err))
			}
			if err := cfg.ReloadFromDiskLocked(); err != nil {
				errs = append(errs, fmt.Errorf("reloading previous config: %w", err))
			}
			// Token store and service accounts are rolled back
			// only when the import actually manages them
			// (writeTokens / backup.ServiceAccounts non-nil,
			// mirroring the journal's ServiceAccountsManaged):
			// an old-format backup never touches them, so
			// restoring the snapshot would delete accounts
			// added after it was taken for no reason.
			if writeTokens {
				if prevTokensErr == nil {
					if err := writeFileAtomic(tokensPath, prevTokens); err != nil {
						errs = append(errs, fmt.Errorf("restoring token store: %w", err))
					}
				} else if err := removeAndSyncDir(tokensPath); err != nil {
					errs = append(errs, fmt.Errorf("removing imported token store: %w", err))
				}
			}
			if backup.ServiceAccounts != nil {
				if err := installServiceAccounts(cfg.CredentialsDir(), prevSAs); err != nil {
					errs = append(errs, fmt.Errorf("restoring service accounts: %w", err))
				}
			}
			if pool != nil {
				if err := reloadPoolAfterMutation(loadCtx, pool); err != nil {
					errs = append(errs, fmt.Errorf("reloading previous accounts: %w", err))
				}
			}
			return errors.Join(errs...)
		}
		fail := func(msg string, err error) {
			// Detail to the server log only; the client gets a
			// generic 500 (paths/OS errors are not client data).
			log.Printf("backup: import failed: %s%s", msg, logErrStatus(err))
			if rerr := rollback(); rerr != nil {
				// Keep journal + .bak copies: startup recovery
				// retries the rollback from the journal. Block
				// mutations meanwhile: anything changed now
				// would be rolled back (or resurrected) at
				// that restart.
				cfg.MarkJournalPending()
				log.Printf("backup: import rollback failed: %s (journal and .bak copies kept for startup recovery)", logErrStatus(rerr))
				writeErr(w, http.StatusInternalServerError,
					"Backup import failed and rollback did not complete. Restart the server to run journal recovery, or restore the .bak copies manually. Check the server log for details.")
				return
			}
			removeBakCopies()
			if consumeTOTP {
				if rerr := cfg.RaiseTOTPCounterLocked(totpCounter, totpSecretHash); rerr != nil {
					log.Printf("backup: preserving consumed TOTP counter after rollback: %s", logErrStatus(rerr))
				}
			}
			if markerPresent, cerr := journal.ClearState(); cerr != nil {
				log.Printf("backup: clearing import journal after rollback: %s", logErrStatus(cerr))
				if markerPresent {
					cfg.MarkJournalCleanupPending()
					writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
						"detail": "Backup import failed; the previous configuration was restored, but the import recovery journal cleanup is pending. Restart the server to finish cleanup before importing again. Check the server log for details.",
						"code":   "import_journal_cleanup_pending",
					})
					return
				}
				cfg.MarkJournalPending()
				writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
					"detail": "Backup import failed; the previous configuration was restored, but the import recovery journal could not be removed. WARNING: restart the server to run journal recovery before making any configuration changes; changes are blocked until then. Check the server log for details.",
					"code":   "import_journal_pending",
				})
				return
			}
			writeErr(w, http.StatusInternalServerError,
				"Backup import failed; the previous configuration was restored. Check the server log for details.")
		}

		if err := writeFileAtomic(cfg.ConfigPath(), configJSON); err != nil {
			fail("Failed to write the restored config: ", err)
			return
		}
		if err := cfg.ReloadFromDiskLocked(); err != nil {
			fail("Restored config failed to load: ", err)
			return
		}
		// Token bytes verbatim (already validated sealed, or the
		// re-sealed preserved store): writing them directly under
		// the token lock cannot re-seal anything under the wrong
		// key and preserves unknown record fields. Skipped when a
		// tokens-missing backup keeps the existing store as-is.
		if writeTokens {
			if err := writeFileAtomic(tokensPath, tokensJSON); err != nil {
				fail("Failed to write the restored token store: ", err)
				return
			}
		}
		if backup.ServiceAccounts != nil {
			saFiles := make(map[string][]byte, len(backup.ServiceAccounts))
			for name, raw := range backup.ServiceAccounts {
				saFiles[name] = []byte(raw)
			}
			if err := installServiceAccounts(cfg.CredentialsDir(), saFiles); err != nil {
				fail("Failed to write restored service accounts: ", err)
				return
			}
		}
		if pool != nil {
			if err := reloadPoolAfterMutation(loadCtx, pool); err != nil {
				fail("Restored accounts failed to load: ", err)
				return
			}
			// Every backup record must be readable under the live
			// configuration (e.g. an env token key could differ from
			// the backup's); a short count means accounts would
			// silently vanish, so roll back instead.
			if got := len(pool.ReadTokens()); got != expectedAccounts {
				fail("Restored accounts failed verification: ",
					fmt.Errorf("only %d of %d token records are readable", got, expectedAccounts))
				return
			}
		}
		// Verified: mark the journal committed BEFORE cleanup
		// and before reporting success, so a crash from here on
		// cleans up instead of rolling back a completed import.
		// A plain commit-mark failure is an import failure
		// (rollback while we still can); an ambiguous one means
		// startup recovery may already treat the import as
		// committed, so rolling back would be undone by that
		// cleanup — report the verified import as done, with a
		// warning, and let the next startup finish cleanup.
		if err := journal.MarkCommitted(); err != nil {
			if errors.Is(err, config.ErrImportJournalCommitAmbiguous) {
				// Ambiguous is not automatically cleanup-only:
				// only a DURABLE committed marker rules out a
				// startup rollback of this verified import.
				// Without one, mutations must block until the
				// restart resolves the journal, exactly like a
				// prepared journal — anything changed meanwhile
				// could be rolled back at that restart.
				if importJournalMarkerPresent(cfg) {
					cfg.MarkJournalCleanupPending()
					log.Printf("backup: import journal commit ambiguous: %s (import verified, committed marker durable; startup recovery will clean up)", logErrStatus(err))
					warnings = append(warnings, "the import completed and verified, but its recovery journal could not be finalized; restart the server to finish cleanup before importing again")
				} else {
					cfg.MarkJournalPending()
					log.Printf("backup: import journal commit ambiguous and committed marker not durable: %s (import verified but journal may roll back at restart; mutations blocked until then)", logErrStatus(err))
					warnings = append(warnings, "the import completed and verified, but its recovery journal could not be finalized and may roll back at the next restart; WARNING: restart the server to run journal recovery before making any configuration changes — changes are blocked until then")
				}
			} else {
				fail("Failed to commit the backup import journal: ", err)
				return
			}
		}
		removeBakCopies()
		if markerPresent, err := journal.ClearState(); err != nil {
			log.Printf("backup: clearing committed import journal: %s", logErrStatus(err))
			if markerPresent {
				cfg.MarkJournalCleanupPending()
				warnings = append(warnings, "the import completed, but its recovery journal cleanup is pending; restart the server to finish cleanup before importing again")
			} else {
				cfg.MarkJournalPending()
				warnings = append(warnings, "the import completed, but its recovery journal could not be finalized; restart the server to run journal recovery before making configuration changes")
			}
		} else {
			cfg.ClearJournalCleanupPending()
		}
		// Sessions were already killed by the target session
		// version installed into the restored config before the
		// reload (above): there is no post-reload bump and no
		// resurrection window.
		// The restored grants are a fresh start: sticky
		// reconnect_required marks from the pre-restore pool must
		// not whitewash-block a successful probe of the restored
		// accounts. Clearing also bumps the per-account health
		// generation, so a probe that started before the import
		// cannot re-mark (or heal) health afterwards.
		if pool != nil {
			pool.ClearAllHealth()
		}
		releaseLocks()
		auditLog(cfg, "backup_imported", fmt.Sprintf("%d account(s)", expectedAccounts))
		setSessionCookie(cfg, w, r, "", -1)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":               true,
			"accounts":         expectedAccounts,
			"service_accounts": len(backup.ServiceAccounts),
			"warnings":         warnings,
			"message":          "Backup restored. Sign in again with the restored credentials.",
		})
	})
}
