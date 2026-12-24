// Package config mirrors the config loading from the original Node version (lines 15-133).
package config

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/url"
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

	"drivestash/internal/app/crypto"
)

// MaxSessionVersion bounds session_version. Values above 2^31 are
// rejected by the loader and by backup import alike, so a config or
// backup can never install a version the next startup refuses (which
// would brick the install). Bumping past the bound rotates secret_key
// and restarts the version at 1 instead of wrapping.
const MaxSessionVersion = 1<<31 - 1

// MaxUploadBytesLimit is the effective ceiling for MAX_UPLOAD_BYTES.
// A larger configured value is clamped to it rather than rejected:
// it is already effectively unlimited (no disk or Drive quota comes
// near it), and the headroom below math.MaxInt64 keeps every
// downstream addition safe — the router's multipart-slack body cap
// (+1 MiB), the upload handler's declared-size check (+64 KiB) and
// the staging sink's chunk arithmetic can never overflow into a
// negative limit that would reject every declared upload or
// silently drop the body cap.
const MaxUploadBytesLimit = math.MaxInt64 - (1 << 20)

// Size caps for the state files this package reads and rewrites.
// maxConfigFileBytes bounds oauth_config.json on load, on every
// persist-path re-read, and on the indented bytes a persist may
// produce: a hand-edited or planted config must not be slurped or
// re-emitted unbounded (a compact deeply-nested unknown value
// expands quadratically under indentation). 64 MiB matches the
// import-journal cap and sits above the handlers' state-file
// reads of the same file (16 MiB export, 48 MiB pre-import
// snapshot), so no config those paths accept is refused here.
// maxTokenStoreFileBytes bounds the legacy token-store read in
// ensureSecrets the same way (48 MiB, the pre-import snapshot cap
// for that file; the live token store caps itself at 16 MiB).
const (
	maxConfigFileBytes     = 64 << 20
	maxTokenStoreFileBytes = 48 << 20
)

// errConfigTooLarge marks a state file (or its indented rewrite)
// over its size cap.
var errConfigTooLarge = errors.New("state file too large")

// readFileCapped reads a regular file with a hard size cap: the
// stat size is checked before opening and the read itself is
// limited to maxBytes+1, so a file that grows (or is swapped)
// between the two is still refused instead of slurped. A symlink
// to a regular file is followed (a legitimate operator shape;
// persist replaces the link itself via rename), but a non-regular
// target (FIFO, device, directory) is refused before opening, so
// the read can never block on a pipe. os.IsNotExist is preserved.
func readFileCapped(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if info, err = os.Stat(path); err != nil {
			return nil, err
		}
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (%s); refusing to read it", path, info.Mode().Type())
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s is %d bytes, over the %d-byte cap; refusing to read it", errConfigTooLarge, path, info.Size(), maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (%s); refusing to read it", path, info.Mode().Type())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s grew past the %d-byte cap while reading; refusing it", errConfigTooLarge, path, maxBytes)
	}
	return data, nil
}

// cappedWriter aborts a write once more than limit bytes have
// been written, so an encoder streaming into it cannot grow the
// destination past the cap.
type cappedWriter struct {
	w         io.Writer
	remaining int64
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > c.remaining {
		return 0, errConfigTooLarge
	}
	n, err := c.w.Write(p)
	c.remaining -= int64(n)
	return n, err
}

// marshalIndentCapped is json.MarshalIndent(v, "", "  ") with a
// hard output cap, byte-identical for values under it (the
// encoder's trailing newline is trimmed to match MarshalIndent;
// callers append their own). The cap is enforced BEFORE encoding
// by indentedJSONSize: encoding/json buffers the whole compact
// and indented forms internally before writing anything, so a
// capped writer alone would only bound the destination, not the
// allocation a deeply-nested unknown config value expands into.
// The capped writer stays as a second line of defence.
func marshalIndentCapped(v interface{}, maxBytes int64) ([]byte, error) {
	est, err := indentedJSONSize(v, 0, maxBytes)
	if err != nil {
		return nil, err
	}
	if est > maxBytes {
		return nil, fmt.Errorf("%w: indented oauth_config.json would exceed the %d-byte cap; refusing to persist it — shrink or remove oversized unknown keys in oauth_config.json and retry", errConfigTooLarge, maxBytes)
	}
	var buf bytes.Buffer
	buf.Grow(int(est) + 1)
	enc := json.NewEncoder(&cappedWriter{w: &buf, remaining: maxBytes + 1})
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		if errors.Is(err, errConfigTooLarge) {
			return nil, fmt.Errorf("%w: indented oauth_config.json would exceed the %d-byte cap; refusing to persist it", errConfigTooLarge, maxBytes)
		}
		return nil, err
	}
	out := buf.Bytes()
	out = bytes.TrimSuffix(out, []byte("\n"))
	if int64(len(out)) > maxBytes {
		return nil, fmt.Errorf("%w: indented oauth_config.json would exceed the %d-byte cap; refusing to persist it", errConfigTooLarge, maxBytes)
	}
	return out, nil
}

// indentedJSONSize returns the exact size of v as rendered by
// json.MarshalIndent(v, "", "  ") for the value shapes a config
// raw map carries (decoded JSON values, native scalars,
// map[string]int64, json.RawMessage), saturating at cap+1: as
// soon as the running total passes cap it returns cap+1 without
// walking the rest, and the remaining budget is passed down so a
// deeply-nested value is refused after O(sqrt(cap)) levels of
// indentation instead of after materialising its expansion.
// Unknown leaf types fall back to estimating their compact
// marshal's decoded form (callers never pass one).
func indentedJSONSize(v interface{}, depth int, cap int64) (int64, error) {
	add := func(total, n int64) int64 {
		if total > cap || n > cap-total {
			return cap + 1
		}
		return total + n
	}
	switch t := v.(type) {
	case nil:
		return 4, nil
	case bool:
		if t {
			return 4, nil
		}
		return 5, nil
	case string:
		return add(0, jsonEscapedStringLen(t)), nil
	case json.Number:
		return add(0, int64(len(t))), nil
	case json.RawMessage:
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.UseNumber()
		var decoded interface{}
		if err := dec.Decode(&decoded); err != nil {
			return 0, err
		}
		size, err := indentedJSONSize(decoded, depth, cap)
		if err != nil {
			return 0, err
		}
		// The encoder preserves raw string spellings ("\u0041"
		// stays 8 bytes where the decoded estimate counts 3);
		// 5 bytes of slack per raw byte keeps this an upper
		// bound. Config raw maps carry no RawMessage today —
		// this is defence for future callers.
		return add(size, 5*int64(len(t))), nil
	case int:
		return add(0, int64(len(strconv.Itoa(t)))), nil
	case int64:
		return add(0, int64(len(strconv.FormatInt(t, 10)))), nil
	case []byte:
		// Base64 string form: 4 chars per 3 bytes, plus quotes.
		return add(2, 4*int64((len(t)+2)/3)), nil
	case map[string]interface{}:
		if len(t) == 0 {
			return 2, nil
		}
		total := int64(2 + 2*len(t) + 2*depth)
		if total > cap {
			return cap + 1, nil
		}
		for k, elem := range t {
			total = add(total, int64(2*(depth+1))+jsonEscapedStringLen(k)+2)
			if total > cap {
				return cap + 1, nil
			}
			size, err := indentedJSONSize(elem, depth+1, cap-total)
			if err != nil {
				return 0, err
			}
			total = add(total, size)
			if total > cap {
				return cap + 1, nil
			}
		}
		return total, nil
	case map[string]int64:
		if len(t) == 0 {
			return 2, nil
		}
		total := int64(2 + 2*len(t) + 2*depth)
		if total > cap {
			return cap + 1, nil
		}
		for k, elem := range t {
			total = add(total, int64(2*(depth+1))+jsonEscapedStringLen(k)+2+
				int64(len(strconv.FormatInt(elem, 10))))
			if total > cap {
				return cap + 1, nil
			}
		}
		return total, nil
	case []interface{}:
		if len(t) == 0 {
			return 2, nil
		}
		total := int64(2 + 2*len(t) + 2*depth)
		if total > cap {
			return cap + 1, nil
		}
		for _, elem := range t {
			total = add(total, int64(2*(depth+1)))
			if total > cap {
				return cap + 1, nil
			}
			size, err := indentedJSONSize(elem, depth+1, cap-total)
			if err != nil {
				return 0, err
			}
			total = add(total, size)
			if total > cap {
				return cap + 1, nil
			}
		}
		return total, nil
	default:
		// Unknown leaf shape: marshal compactly, then estimate
		// the decoded form so indentation is accounted for.
		// Callers pass only the shapes above, so this never
		// runs on the persist path.
		data, err := json.Marshal(t)
		if err != nil {
			return 0, err
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		var decoded interface{}
		if err := dec.Decode(&decoded); err != nil {
			return 0, err
		}
		return indentedJSONSize(decoded, depth, cap)
	}
}

// jsonEscapedStringLen is the exact length of s as a JSON string
// literal under encoding/json's default (HTML-escaping) rules.
func jsonEscapedStringLen(s string) int64 {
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

// DefaultAdminPassword is the public bootstrap password applied
// to a fresh install with no admin_password_hash. It is public
// knowledge (README), so: a stored hash verifying against it
// forces must-change at load, and setting the password TO it is
// refused (ErrDefaultAdminPassword) on every config path.
const DefaultAdminPassword = "ChangeMe"

// ErrDefaultAdminPassword reports an attempt to set the admin
// password to the public default (DefaultAdminPassword).
var ErrDefaultAdminPassword = errors.New("the admin password must not be the public default \"ChangeMe\"; choose a different password")

// ErrJournalPending reports a config mutation refused because a
// backup-import journal could not be cleared after an in-process
// rollback (see MarkJournalPending): the prepared journal may
// still be on disk, so the next restart would roll the config,
// token store and service accounts back to the pre-import
// snapshot. Any mutation made meanwhile would be silently undone
// (or a revoked session / rotated credential resurrected), so
// mutations fail closed with this error until the operator
// restarts and startup journal recovery resolves it.
var ErrJournalPending = errors.New("a backup import journal is still pending recovery; restart the server to run journal recovery before making changes")

// ErrConfigWriteLanded reports a config mutation whose rename
// LANDED on disk (and whose in-memory state was therefore kept,
// not rolled back) but whose directory fsync failed, so the
// change is live in memory and in oauth_config.json yet may not
// survive a crash. It is distinguishable with errors.Is /
// IsConfigWriteLanded precisely so callers do NOT treat it like
// an ordinary failed write: rolling back handler state that
// mirrors the config (sessions, TOTP enrollment, password) or
// blindly retrying a non-idempotent change (session bump, TOTP
// disable) would split memory from disk, and a restart would
// revive the reported-failed mutation. The correct follow-up is
// ConfirmDurability (retry the directory fsync and .bak
// cleanup); an idempotent/no-op retry of the same mutation also
// discharges first and only then reports success. Until
// durability is confirmed, config refuses any persist that
// would revert the landed change (ErrLandedStateDiverged) and
// any other persist whose pre-discharge fsync still fails
// (ErrConfigDurabilityUnconfirmed), so an unrelated write can
// never silently revert the landed file.
var ErrConfigWriteLanded = errors.New("config change landed on disk and is live in memory, but its crash durability could not be confirmed (directory fsync failed); do not roll it back or blindly retry a non-idempotent change — confirm durability or restart")

// ErrConfigDurabilityUnconfirmed reports a success path refused
// because a previous landed write (or its secret-bearing .bak
// cleanup) still could not be confirmed durable. The attempted
// mutation did not write anything; retrying it after the
// filesystem recovers (or calling ConfirmDurability first) is
// safe.
var ErrConfigDurabilityUnconfirmed = errors.New("a previous config write landed but its crash durability is still unconfirmed; refusing to report success or write over it until a directory fsync succeeds")

// ErrLandedStateDiverged reports an attempted persist (or
// durability confirmation) from in-memory state that would
// revert a landed-but-unconfirmed change back to its pre-change
// values — the split-brain a caller rollback after
// ErrConfigWriteLanded would otherwise cause. Nothing was
// written. AdoptLandedState restores the landed state into
// memory (then discharges); after a successful
// ConfirmDurability from the landed state, deliberately
// reverting the change is an ordinary new write again.
var ErrLandedStateDiverged = errors.New("in-memory config state would revert a landed but durability-unconfirmed change; refusing to write — adopt the landed state (AdoptLandedState) or confirm durability from it first")

// IsConfigWriteLanded reports whether err is (or wraps)
// ErrConfigWriteLanded: the mutation is live in memory and on
// disk, only crash-durability is unconfirmed. See
// ErrConfigWriteLanded for the caller contract.
func IsConfigWriteLanded(err error) bool {
	return errors.Is(err, ErrConfigWriteLanded)
}

// IsReservedExampleHost reports whether host is one of the
// RFC 2606 reserved example domains (example.com/.org/.net, the
// .example TLD, or a subdomain of any of them): placeholder
// values copied verbatim from documentation. Such a host is
// never a real deployment origin, so BACKEND_URL/AUTH_URL values
// naming one must not earn credentialed CORS/CSP trust or be
// handed to the frontend as an API origin.
func IsReservedExampleHost(host string) bool {
	host = strings.ToLower(TrimIdentifier(host))
	if i := strings.LastIndex(host, ":"); i != -1 && !strings.Contains(host[:i], ":") {
		host = host[:i]
	}
	host = strings.TrimSuffix(host, ".")
	for _, reserved := range []string{"example.com", "example.org", "example.net", "example"} {
		if host == reserved || strings.HasSuffix(host, "."+reserved) {
			return true
		}
	}
	return false
}

// IsDefaultAdminPasswordHash reports whether hash is a usable
// bcrypt hash of the public default password. A malformed or
// out-of-cost-range hash never matches (login with it can never
// succeed either), and is not fed to bcrypt unbounded. Results
// are cached (bounded) by exact hash: load, trial-load, reload
// and apply paths re-check the same hash, and each uncached
// check is a full bcrypt compare. A freshly generated hash of a
// new password is a cache miss by construction (random salt, and
// config never sees the plaintext), so a password change still
// pays this compare once; the cache only removes the repeats
// for a hash that is already stored.
func IsDefaultAdminPasswordHash(hash string) bool {
	cost, ok := crypto.BcryptCost(hash)
	if !ok || cost < 4 || cost > 16 {
		return false
	}
	defaultHashCacheMu.Lock()
	if result, hit := defaultHashCache[hash]; hit {
		defaultHashCacheMu.Unlock()
		return result
	}
	defaultHashCacheMu.Unlock()
	result := crypto.CompareHashPassword(hash, DefaultAdminPassword)
	defaultHashCacheMu.Lock()
	if len(defaultHashCache) >= 64 {
		defaultHashCache = map[string]bool{}
	}
	defaultHashCache[hash] = result
	defaultHashCacheMu.Unlock()
	return result
}

var (
	defaultHashCacheMu sync.Mutex
	defaultHashCache   = map[string]bool{}
)

// AAD bindings for the config secrets sealed at rest. Other
// readers of the raw config file (backup export/import validation)
// must open these fields with crypto.DecryptSecretBound and the
// matching binding; the plain unbound DecryptSecret rejects
// bound values by design.
const (
	ConfigClientSecretBinding = "config:client_secret"
	ConfigTOTPSecretBinding   = "config:totp_secret"
)

// clampMaxUploadBytes bounds a configured upload limit to
// MaxUploadBytesLimit (see above).
func clampMaxUploadBytes(n int64) int64 {
	if n > MaxUploadBytesLimit {
		return MaxUploadBytesLimit
	}
	return n
}

// Config holds the entire runtime configuration, mirroring the original Node version state.
// Fields mutable through the admin settings panel are guarded by mu.
type Config struct {
	mu *sync.RWMutex
	// writeMu serializes whole multi-step config mutations (settings,
	// TOTP, session bumps, backup import) so a concurrent write cannot
	// interleave between the file write and the in-memory swap. Every
	// public mutator takes writeMu before mu; LockWrites exposes it to
	// handlers that must hold it across a whole verify-and-apply
	// sequence (backup import/export, step-up-bound TOTP/OAuth-
	// credential/account-delete changes, connect callback). The
	// *Locked variants assume the caller already holds it.
	writeMu *sync.Mutex
	// tokenMu serializes oauth_tokens.json mutations against backup
	// export/import. It lives on Config (shared by the drive pool and
	// the handlers) so every token writer — connect, delete, refresh
	// rotation, plaintext migration, backup replace — excludes the
	// others. Lock order: writeMu before tokenMu.
	tokenMu *sync.Mutex
	// strictTrial marks a LoadStrict trial config (backup import):
	// environment secret overrides are ignored so the file's own keys
	// are what get validated, and nothing is minted or written.
	strictTrial bool
	// recovery marks a LoadRecovery config (set-password): undecryptable
	// stored secrets are reported and preserved, never fatal, and no
	// keys are minted behind the operator's back.
	recovery bool
	// warnings collects tolerant-migration warnings from the last load.
	warnings []configWarning
	// fileTokenKey is the token_encryption_key as stored in the file,
	// before any TOKEN_ENCRYPTION_KEY override.
	fileTokenKey string
	// clientSecretUndecryptable / totpSecretUndecryptable (recovery
	// only): the stored ciphertext could not be opened; persistLocked
	// preserves it verbatim instead of overwriting it with "".
	clientSecretUndecryptable bool
	totpSecretUndecryptable   bool
	// revokedJTIs is the per-token logout denylist: jti -> exp (unix).
	revokedJTIs map[string]int64
	// memoryRevokedJTIs is a process-lifetime logout denylist overlay.
	// It is populated on every RevokeJTI and is the only revocation
	// record while a prepared import journal blocks config persists:
	// logout must still kill the presented token in this process even
	// though writing the denylist would be rolled back at restart.
	// ReloadFromDisk deliberately preserves it. Restart recovery is
	// the documented boundary: the operator must restart to resolve
	// the journal, after which pre-import sessions are governed by
	// the restored snapshot.
	memoryRevokedJTIs map[string]int64
	// Env-override tracking: values sourced from the environment win
	// over the file at runtime but are never persisted back into it
	// (an env secret must not leak into oauth_config.json or backups).
	envTokenKey        bool
	envAdminDomainOnly bool
	envBackendURL      bool
	envAuthURL         bool
	envCap             bool
	// Load-captured env override values. Re-applying env overrides
	// after a settings save uses these, never a fresh os.Getenv:
	// the values were validated/parsed once at load (parseBoolStrict
	// spellings like "enabled", whitespace-trimmed numbers), and a
	// later process-env change must not silently change the
	// effective settings the operator started with.
	envAdminDomainOnlyValue bool
	envBackendURLValue      string
	envAuthURLValue         string
	envCapValue             int64
	// fileHash/fileExists fingerprint oauth_config.json as last
	// loaded or persisted by this process. persistLocked refuses to
	// overwrite a file that changed on disk behind our back
	// (manual edit, another tool) instead of silently clobbering
	// it with in-memory state; backup import/reload refresh the
	// fingerprint through loadConfigFile. Guarded by mu (load and
	// ensureSecrets run before the Config is shared).
	fileHash   string
	fileExists bool
	// fileCanonical is the canonical JSON of the file as last
	// loaded/persisted: a formatting-only external rewrite (same
	// JSON value, different bytes) is recognised and accepted at
	// the next persist instead of bricking every write — including
	// the TOTP replay-counter persist — until a restart.
	fileCanonical string
	// fileRawKeysClean: the file bytes at fileHash already
	// passed checkConfigRawKeys (or were written by this
	// process from a decoded map, so they cannot carry
	// duplicate/repaired keys). persistLocked skips the full
	// raw-key token scan for those exact bytes — it ran on
	// every persist (every TOTP consume) over a file this
	// process itself wrote. Any fingerprint change (load,
	// formatting-only external rewrite, reload) clears it.
	fileRawKeysClean bool
	// durabilityPending: a persist/ensureSecrets rename landed
	// but its directory fsync failed, so the new file is live
	// yet may not survive a crash. The fingerprint was adopted
	// (the write is ours), but no later persist may report
	// success — least of all the canonical no-op skip, which
	// writes nothing — until a directory fsync actually
	// succeeds. pendingBakRemoval: the .bak copy that same
	// persist wrote (it holds every secret the config holds)
	// still has to be verified-and-removed once durability is
	// confirmed; only a .bak this process wrote is ever
	// removed this way. Guarded by mu.
	durabilityPending bool
	pendingBakRemoval bool
	// landedBaseState / landedState track a landed-but-unsynced
	// persist (ErrConfigWriteLanded): the in-memory state before
	// the mutation (lastDurableState at the time) and the landed
	// state the file now holds. Mutators keep the landed state
	// in memory instead of rolling back; the pair lets persist
	// refuse a later write that would revert a landed-delta
	// field to its base value (a caller rollback, or an
	// unrelated write from diverged memory) while still allowing
	// a superseding third value once discharge succeeds.
	// lastDurableState is the snapshot matching the file after
	// the last load / successful persist / reload. All guarded
	// by mu; snapshots are deep copies (denylist map included).
	landedBaseState  *configStateSnapshot
	landedState      *configStateSnapshot
	lastDurableState *configStateSnapshot

	secretKey          string
	tokenKey           string
	rootFolderID       string
	clientID           string
	clientSecret       string
	redirectURI        string
	adminPasswordHash  string
	mustChangePassword bool
	// mustChangePasswordOverride is the in-memory forced-change
	// gate: set when the stored hash is detected to verify against
	// the public default password (at load, at login via
	// ForceMustChangePasswordInMemory, or when persisting the flag
	// failed), even if the persisted must_change_password flag is
	// absent/false or could not be written. MustChangePassword
	// reports persisted||override. It is cleared only when the
	// password actually changes to a non-default hash (settings
	// apply / SetAdminPassword / reload of a config whose hash is
	// not the default); a successful persist while it is set also
	// writes must_change_password=true, so the gate survives
	// restart even if the original flag write failed.
	mustChangePasswordOverride bool
	adminUsername              string
	sessionVersion             int64
	totpSecret                 string
	totpLastCounter            int64
	primaryDownloadAccount     string
	accountStorageCapBytes     int64
	capConfigured              bool
	maxUploadBytes             int64
	uploadTmpDir               string
	credentialsDir             string
	staticDir                  string
	baseDir                    string
	path                       string
	backendURL                 string
	authURL                    string
	port                       string
	bindAddr                   string
	appDomain                  string
	// appDomainSet: APP_DOMAIN was explicitly set to a real
	// (non-example.com) domain; redirect-host enforcement and
	// other domain trust apply only then, so installs that never
	// set it — or left the example.com placeholder — keep working
	// without trusting a domain they do not own.
	appDomainSet    bool
	apiHost         string
	adminDomainOnly bool
	// trustCFConnectingIP: TRUST_CF_CONNECTING_IP=1 was set at
	// load. Only then may the CF-Connecting-IP header (from a
	// loopback peer) name the client: a generic loopback reverse
	// proxy (nginx/Caddy) forwards a client-supplied
	// CF-Connecting-IP verbatim unless told to strip it, so
	// trusting it by default lets any client mint fresh
	// rate-limit identities. Enable ONLY when Cloudflare
	// itself terminates the connection and overwrites the
	// header. Immutable after load.
	trustCFConnectingIP bool
	// journalPending is set (MarkJournalPending) when an import
	// rollback succeeded but its journal could not be cleared:
	// config mutations then fail with ErrJournalPending until
	// restart. Guarded by mu.
	journalPending bool
	// journalCleanupPending records a committed journal/marker that
	// could not be fully removed. Unlike journalPending it never
	// blocks mutations: the durable committed marker means startup
	// recovery can only clean up, never roll back. It is surfaced
	// for operator visibility and cleared by a later successful
	// import cleanup (or restart recovery).
	journalCleanupPending bool
}

type configWarning struct {
	key string
	msg string
}

// configStateSnapshot is every persist-relevant mutable field,
// captured for landed-write tracking (see landedState). Env
// override flags/values and paths are load-immutable and not
// captured; memoryRevokedJTIs is a process overlay that is
// never persisted and likewise excluded.
type configStateSnapshot struct {
	secretKey                  string
	tokenKey                   string
	fileTokenKey               string
	rootFolderID               string
	clientID                   string
	clientSecret               string
	clientSecretUndecryptable  bool
	redirectURI                string
	adminPasswordHash          string
	mustChangePassword         bool
	mustChangePasswordOverride bool
	adminUsername              string
	sessionVersion             int64
	totpSecret                 string
	totpSecretUndecryptable    bool
	totpLastCounter            int64
	primaryDownloadAccount     string
	accountStorageCapBytes     int64
	backendURL                 string
	authURL                    string
	adminDomainOnly            bool
	revokedJTIs                map[string]int64
}

// snapshotLocked deep-copies the persist-relevant state. Must
// hold c.mu (load/ensureSecrets run before sharing).
func (c *Config) snapshotLocked() *configStateSnapshot {
	s := &configStateSnapshot{
		secretKey:                  c.secretKey,
		tokenKey:                   c.tokenKey,
		fileTokenKey:               c.fileTokenKey,
		rootFolderID:               c.rootFolderID,
		clientID:                   c.clientID,
		clientSecret:               c.clientSecret,
		clientSecretUndecryptable:  c.clientSecretUndecryptable,
		redirectURI:                c.redirectURI,
		adminPasswordHash:          c.adminPasswordHash,
		mustChangePassword:         c.mustChangePassword,
		mustChangePasswordOverride: c.mustChangePasswordOverride,
		adminUsername:              c.adminUsername,
		sessionVersion:             c.sessionVersion,
		totpSecret:                 c.totpSecret,
		totpSecretUndecryptable:    c.totpSecretUndecryptable,
		totpLastCounter:            c.totpLastCounter,
		primaryDownloadAccount:     c.primaryDownloadAccount,
		accountStorageCapBytes:     c.accountStorageCapBytes,
		backendURL:                 c.backendURL,
		authURL:                    c.authURL,
		adminDomainOnly:            c.adminDomainOnly,
		revokedJTIs:                make(map[string]int64, len(c.revokedJTIs)),
	}
	for jti, exp := range c.revokedJTIs {
		s.revokedJTIs[jti] = exp
	}
	return s
}

// restoreSnapshotLocked installs a snapshot as the live state
// (AdoptLandedState). Must hold c.mu and writeMu.
func (c *Config) restoreSnapshotLocked(s *configStateSnapshot) {
	c.secretKey = s.secretKey
	c.tokenKey = s.tokenKey
	c.fileTokenKey = s.fileTokenKey
	c.rootFolderID = s.rootFolderID
	c.clientID = s.clientID
	c.clientSecret = s.clientSecret
	c.clientSecretUndecryptable = s.clientSecretUndecryptable
	c.redirectURI = s.redirectURI
	c.adminPasswordHash = s.adminPasswordHash
	c.mustChangePassword = s.mustChangePassword
	c.mustChangePasswordOverride = s.mustChangePasswordOverride
	c.adminUsername = s.adminUsername
	c.sessionVersion = s.sessionVersion
	c.totpSecret = s.totpSecret
	c.totpSecretUndecryptable = s.totpSecretUndecryptable
	c.totpLastCounter = s.totpLastCounter
	c.primaryDownloadAccount = s.primaryDownloadAccount
	c.accountStorageCapBytes = s.accountStorageCapBytes
	c.backendURL = s.backendURL
	c.authURL = s.authURL
	c.adminDomainOnly = s.adminDomainOnly
	c.revokedJTIs = make(map[string]int64, len(s.revokedJTIs))
	for jti, exp := range s.revokedJTIs {
		c.revokedJTIs[jti] = exp
	}
}

// landedDivergedLocked reports whether the current in-memory
// state would revert any field the landed write changed back
// to its pre-change (base) value. A field holding the landed
// value is preserved; a third value is a superseding change
// made on top of the landed state and is allowed (once
// discharge succeeds); only an exact return to base — a caller
// rollback, or an unrelated mutation built on rolled-back
// memory — is divergence. The denylist is judged per entry: a
// landed-added revocation missing (or back at its base expiry)
// or a landed-removed entry restored at its base expiry is a
// revert. Must hold c.mu.
func (c *Config) landedDivergedLocked() bool {
	if c.landedState == nil || c.landedBaseState == nil {
		return false
	}
	base, landed, cur := c.landedBaseState, c.landedState, c.snapshotLocked()
	reverted := func(b, l, v interface{}) bool {
		return b != l && v == b
	}
	if reverted(base.secretKey, landed.secretKey, cur.secretKey) ||
		reverted(base.tokenKey, landed.tokenKey, cur.tokenKey) ||
		reverted(base.fileTokenKey, landed.fileTokenKey, cur.fileTokenKey) ||
		reverted(base.rootFolderID, landed.rootFolderID, cur.rootFolderID) ||
		reverted(base.clientID, landed.clientID, cur.clientID) ||
		reverted(base.clientSecret, landed.clientSecret, cur.clientSecret) ||
		reverted(base.clientSecretUndecryptable, landed.clientSecretUndecryptable, cur.clientSecretUndecryptable) ||
		reverted(base.redirectURI, landed.redirectURI, cur.redirectURI) ||
		reverted(base.adminPasswordHash, landed.adminPasswordHash, cur.adminPasswordHash) ||
		reverted(base.mustChangePassword, landed.mustChangePassword, cur.mustChangePassword) ||
		reverted(base.mustChangePasswordOverride, landed.mustChangePasswordOverride, cur.mustChangePasswordOverride) ||
		reverted(base.adminUsername, landed.adminUsername, cur.adminUsername) ||
		reverted(base.sessionVersion, landed.sessionVersion, cur.sessionVersion) ||
		reverted(base.totpSecret, landed.totpSecret, cur.totpSecret) ||
		reverted(base.totpSecretUndecryptable, landed.totpSecretUndecryptable, cur.totpSecretUndecryptable) ||
		reverted(base.totpLastCounter, landed.totpLastCounter, cur.totpLastCounter) ||
		reverted(base.primaryDownloadAccount, landed.primaryDownloadAccount, cur.primaryDownloadAccount) ||
		reverted(base.accountStorageCapBytes, landed.accountStorageCapBytes, cur.accountStorageCapBytes) ||
		reverted(base.backendURL, landed.backendURL, cur.backendURL) ||
		reverted(base.authURL, landed.authURL, cur.authURL) ||
		reverted(base.adminDomainOnly, landed.adminDomainOnly, cur.adminDomainOnly) {
		return true
	}
	for jti, landedExp := range landed.revokedJTIs {
		baseExp, inBase := base.revokedJTIs[jti]
		if inBase && baseExp == landedExp {
			continue // unchanged by the landed write
		}
		curExp, inCur := cur.revokedJTIs[jti]
		if !inCur || (inBase && curExp == baseExp) {
			return true
		}
	}
	for jti, baseExp := range base.revokedJTIs {
		if _, inLanded := landed.revokedJTIs[jti]; inLanded {
			continue
		}
		if curExp, inCur := cur.revokedJTIs[jti]; inCur && curExp == baseExp {
			return true
		}
	}
	return false
}

// noteLandedLocked records a landed-but-unsynced write of the
// current in-memory state. base is the state before the
// mutation (lastDurableState, or the previous landed state
// when this write superseded one). Must hold c.mu.
func (c *Config) noteLandedLocked(base *configStateSnapshot) {
	landed := c.snapshotLocked()
	if base == nil {
		base = landed
	}
	c.landedBaseState, c.landedState = base, landed
	c.durabilityPending = true
}

// DurabilityPending reports whether a landed config write (or
// its .bak cleanup) still awaits durability confirmation. While
// true, success paths discharge first and writes that would
// revert the landed change are refused; see
// ErrConfigWriteLanded.
func (c *Config) DurabilityPending() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.durabilityPending || c.pendingBakRemoval || c.landedState != nil
}

// ConfirmDurability retries the directory fsync (and .bak
// cleanup) for a landed-but-unconfirmed write — the correct
// follow-up to ErrConfigWriteLanded. It reports
// ErrLandedStateDiverged, without clearing the tracking, when
// in-memory state no longer holds the landed change (adopt it
// first with AdoptLandedState).
func (c *Config) ConfirmDurability() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.ConfirmDurabilityLocked()
}

// ConfirmDurabilityLocked is ConfirmDurability for a caller
// already holding LockWrites.
func (c *Config) ConfirmDurabilityLocked() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dischargeDurabilityLocked()
}

// AdoptLandedState restores the landed-but-unconfirmed state
// into memory (undoing any caller rollback that diverged from
// the file) and then confirms durability. With no landed write
// tracked it is just ConfirmDurability.
func (c *Config) AdoptLandedState() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.AdoptLandedStateLocked()
}

// AdoptLandedStateLocked is AdoptLandedState for a caller
// already holding LockWrites.
func (c *Config) AdoptLandedStateLocked() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.landedState != nil {
		c.restoreSnapshotLocked(c.landedState)
	}
	return c.dischargeDurabilityLocked()
}

// defaultString returns s if non-empty, else def.
func defaultString(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// envPath reads a path-valued environment variable (BASE_DIR,
// CREDENTIALS_DIR, UPLOAD_TMP_DIR; CONFIG_PATH is read the same way
// in server.go): surrounding whitespace and U+FEFF are trimmed
// (TrimIdentifier) and a whitespace/FEFF-only value counts as
// unset, matching every other non-secret env override. A unit
// file or compose env carrying `BASE_DIR=' /srv '` (or a stray
// blank/BOM) must not point the server at a directory whose name
// literally starts with a space or U+FEFF.
func envPath(name string) string {
	return TrimIdentifier(os.Getenv(name))
}

// TrimIdentifier trims a non-secret identifier field (admin
// username, client_id, root_folder_id, primary_download_account,
// account email, URL) the way the panel's JavaScript .trim()
// does: Go's TrimSpace plus U+FEFF (BOM / zero-width no-break
// space), which JS strips but Go's unicode.IsSpace does not
// include. Without this a stored "\uFEFFboss" username or
// FEFF-padded root/client_id loaded, imported and exported
// as-is yet could never be typed back through the UI (the
// login/settings forms trim the typed value), so it never
// matched. The two trims repeat so mixed padding
// ("\uFEFF boss \uFEFF") clears fully. Internal FEFF is NOT
// removed here — the field validators reject it. Secrets are
// never passed through this: whitespace there is part of the
// value.
func TrimIdentifier(s string) string {
	for {
		trimmed := strings.Trim(strings.TrimSpace(s), "\uFEFF")
		if trimmed == s {
			return s
		}
		s = trimmed
	}
}

// ValidGoogleClientID is the one client_id shape check shared
// by settings, the setup wizard, backup config and token
// records: a Google OAuth client ID ending in
// .apps.googleusercontent.com, at most 512 chars, with no
// internal whitespace or U+FEFF (callers TrimIdentifier first,
// so anything left inside is part of the value and can never
// match a real Google client ID). Empty is not valid here —
// paths that allow clearing check for "" separately.
func ValidGoogleClientID(id string) bool {
	if id == "" || len(id) > 512 || !strings.HasSuffix(id, ".apps.googleusercontent.com") {
		return false
	}
	return strings.IndexFunc(id, func(r rune) bool {
		return r == '\uFEFF' || unicode.IsSpace(r)
	}) == -1
}

// normalizeAppDomain canonicalizes APP_DOMAIN (scheme/port/path/case/
// trailing dot stripped) so every consumer sees the same host. Mirrors
// middleware.NormalizeAppDomain; duplicated to avoid an import cycle.
func normalizeAppDomain(raw string) string {
	s := TrimIdentifier(strings.ToLower(raw))
	if i := strings.Index(s, "://"); i != -1 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i != -1 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i != -1 {
		s = s[i+1:]
	}
	if !strings.HasPrefix(s, "[") {
		if i := strings.LastIndex(s, ":"); i != -1 {
			s = s[:i]
		}
	}
	s = strings.Trim(s, ".")
	if s == "" || strings.ContainsAny(s, " \t\r\n;,'\"<>\\^`{|}") {
		return ""
	}
	// Same label rules as middleware.NormalizeAppDomain: config must
	// not accept a domain the middleware would then treat as
	// unconfigured (underscores, empty/hyphen-edge labels).
	for _, label := range strings.Split(s, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return ""
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return ""
			}
		}
	}
	return s
}

// canonicalPort validates and canonicalizes a PORT value (" 03098 "
// -> "3098"). Empty means the default.
func canonicalPort(raw string) (string, error) {
	v := TrimIdentifier(raw)
	if v == "" {
		return "3098", nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("PORT=%q is invalid: must be a port number 1-65535", raw)
	}
	return strconv.Itoa(n), nil
}

// canonicalBindAddr validates and canonicalizes BIND_ADDR: whitespace
// trimmed, bracketed IPv6 unwrapped ("[::1]" -> "::1", JoinHostPort
// re-brackets when listening), IPs in canonical form, hostnames
// lowercased without a trailing dot. Scheme/port/path pasted values
// are rejected rather than stripped: a bind address is not a URL.
func canonicalBindAddr(raw string) (string, error) {
	v := TrimIdentifier(raw)
	if v == "" {
		return "127.0.0.1", nil
	}
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		v = v[1 : len(v)-1]
	}
	// IPv6 zone IDs (fe80::1%eth0, bracketed [fe80::1%25eth0] as in
	// URLs) are legitimate bind addresses on link-local interfaces.
	if i := strings.LastIndex(v, "%"); i != -1 {
		zone := strings.TrimPrefix(v[i+1:], "25")
		if ip := net.ParseIP(v[:i]); ip != nil && ip.To4() == nil && validZoneID(zone) {
			return ip.String() + "%" + zone, nil
		}
		return "", fmt.Errorf("BIND_ADDR=%q is invalid: must be an IP address (with optional %%zone) or hostname", raw)
	}
	if ip := net.ParseIP(v); ip != nil {
		return ip.String(), nil
	}
	host := strings.TrimSuffix(strings.ToLower(v), ".")
	if host == "" || len(host) > 253 {
		return "", fmt.Errorf("BIND_ADDR=%q is invalid: must be an IP address or hostname", raw)
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", fmt.Errorf("BIND_ADDR=%q is invalid: must be an IP address or hostname", raw)
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
				return "", fmt.Errorf("BIND_ADDR=%q is invalid: must be an IP address or hostname", raw)
			}
		}
	}
	return host, nil
}

// validZoneID reports whether zone is a usable interface zone ID.
func validZoneID(zone string) bool {
	if zone == "" || len(zone) > 64 {
		return false
	}
	for _, ch := range zone {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' ||
			ch == '-' || ch == '_' || ch == '.') {
			return false
		}
	}
	return true
}

// CanonicalHTTPURL is the single canonicalizer/validator for every
// operator-supplied http(s) URL (BACKEND_URL/AUTH_URL env, the
// backend_url/auth_url/redirect_uri config file keys, and the
// settings/wizard forms): surrounding whitespace is trimmed, scheme
// and host are lowercased, a trailing host dot and a default port are
// stripped, and anything ambiguous is rejected — embedded whitespace
// or controls, backslashes, userinfo (credentials in a URL that gets
// rendered into /config.js and logs), a missing/out-of-range/empty
// port, a fragment, or a host that is neither a valid hostname nor an
// IP literal. Two spellings of the same URL therefore compare equal
// everywhere (change detection, origin trust, redirect matching),
// and a pasted " https://user@host:99999/ " can never slip through
// one path while another path rejects it. Empty input returns "".
// The path is preserved verbatim except that a lone "/" (and, for
// origin-style URLs, trailing slashes) are dropped by callers via
// CanonicalOriginURL; redirect URIs keep their exact path because
// Google matches it byte-for-byte.
func CanonicalHTTPURL(raw string) (string, error) {
	return canonicalHTTPURL(raw, false)
}

// CanonicalOriginURL is CanonicalHTTPURL for backend/auth base URLs:
// query strings are rejected and trailing path slashes are stripped,
// because the panel appends "/api/..." to the value.
func CanonicalOriginURL(raw string) (string, error) {
	return canonicalHTTPURL(raw, true)
}

// CanonicalRedirectURL is CanonicalHTTPURL for the OAuth redirect
// URI: HTTPS is required, except plain http on loopback (Google's
// own rule for development redirects).
func CanonicalRedirectURL(raw string) (string, error) {
	canon, err := canonicalHTTPURL(raw, false)
	if err != nil || canon == "" {
		return canon, err
	}
	u, _ := url.Parse(canon)
	if u.Scheme == "https" {
		return canon, nil
	}
	host := u.Hostname()
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return canon, nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return canon, nil
	}
	return "", fmt.Errorf("redirect URI must be HTTPS (http is allowed only for localhost)")
}

// RedirectURIHostMatchesAppDomain reports whether a canonical
// redirect URI's host is appDomain or a subdomain of it. Loopback
// hosts (localhost / *.localhost / loopback IPs, the http dev
// exception in CanonicalRedirectURL) always match: a local dev
// redirect must not be rejected because APP_DOMAIN names the
// production host. An empty appDomain matches everything (the
// caller decides whether APP_DOMAIN was explicitly set).
func RedirectURIHostMatchesAppDomain(canonURI, appDomain string) bool {
	if appDomain == "" || canonURI == "" {
		return true
	}
	u, err := url.Parse(canonURI)
	if err != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	domain := strings.TrimSuffix(strings.ToLower(appDomain), ".")
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func canonicalHTTPURL(raw string, origin bool) (string, error) {
	v := TrimIdentifier(raw)
	if v == "" {
		return "", nil
	}
	if len(v) > 2048 || strings.ContainsAny(v, " \t\r\n\\\uFEFF") {
		return "", fmt.Errorf("URL is invalid")
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] == 0x7f {
			return "", fmt.Errorf("URL is invalid")
		}
	}
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return "", fmt.Errorf("URL is invalid: must be an http(s) URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("URL is invalid: must be an http(s) URL")
	}
	if u.User != nil {
		return "", fmt.Errorf("URL is invalid: userinfo is not allowed")
	}
	if u.Fragment != "" || strings.Contains(v, "#") {
		return "", fmt.Errorf("URL is invalid: fragments are not allowed")
	}
	if origin && u.RawQuery != "" {
		return "", fmt.Errorf("URL is invalid: query strings are not allowed")
	}
	host := u.Hostname()
	if host == "" || strings.Contains(host, "%") {
		return "", fmt.Errorf("URL is invalid: bad host")
	}
	port := u.Port()
	if strings.HasSuffix(u.Host, ":") && port == "" {
		return "", fmt.Errorf("URL is invalid: empty port")
	}
	if port != "" {
		n, perr := strconv.Atoi(port)
		if perr != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("URL is invalid: port must be 1-65535")
		}
		if (scheme == "http" && n == 80) || (scheme == "https" && n == 443) {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	}
	var canonHost string
	if ip := net.ParseIP(host); ip != nil {
		canonHost = ip.String()
		if strings.Contains(canonHost, ":") {
			canonHost = "[" + canonHost + "]"
		}
	} else {
		h := strings.TrimSuffix(strings.ToLower(host), ".")
		if h == "" || len(h) > 253 {
			return "", fmt.Errorf("URL is invalid: bad host")
		}
		for _, label := range strings.Split(h, ".") {
			if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
				return "", fmt.Errorf("URL is invalid: bad host")
			}
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
					return "", fmt.Errorf("URL is invalid: bad host")
				}
			}
		}
		canonHost = h
	}
	if port != "" {
		canonHost = net.JoinHostPort(strings.Trim(canonHost, "[]"), port)
	}
	path := u.EscapedPath()
	if origin {
		path = strings.TrimRight(path, "/")
	} else if path == "/" {
		// Keep a lone slash for redirect URIs only when the operator
		// typed one; Google matches the registered URI exactly.
	}
	out := scheme + "://" + canonHost + path
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out, nil
}

// isExampleAppDomain reports whether a canonical APP_DOMAIN is
// any RFC 2606 reserved example domain (example.com/.org/.net,
// .example, or a subdomain): placeholders copied from docs must
// never earn host/origin trust, whichever spelling was copied.
func isExampleAppDomain(domain string) bool {
	return IsReservedExampleHost(domain)
}

// canonicalAppDomain validates and canonicalizes APP_DOMAIN (pasted
// scheme/port/path stripped, lowercased). Empty means the default.
func canonicalAppDomain(raw string) (string, error) {
	if TrimIdentifier(raw) == "" {
		return "example.com", nil
	}
	d := normalizeAppDomain(raw)
	if d == "" {
		return "", fmt.Errorf("APP_DOMAIN is invalid: must be a hostname")
	}
	return d, nil
}

// canonicalNetworkEnv is the single validator/canonicalizer for the
// PORT / BIND_ADDR / APP_DOMAIN environment values. loadCommon stores
// exactly what it returns and validateEnv reports exactly its errors,
// so the value that was validated is the value that is listened on /
// trusted — never a raw env string with spaces or brackets that one
// consumer trims and another does not.
func canonicalNetworkEnv() (port, bindAddr, appDomain string, err error) {
	if port, err = canonicalPort(os.Getenv("PORT")); err != nil {
		return "", "", "", err
	}
	if bindAddr, err = canonicalBindAddr(os.Getenv("BIND_ADDR")); err != nil {
		return "", "", "", err
	}
	if appDomain, err = canonicalAppDomain(os.Getenv("APP_DOMAIN")); err != nil {
		return "", "", "", err
	}
	return port, bindAddr, appDomain, nil
}

// maxSymlinkDepth bounds dangling-symlink chasing in
// resolveConfigPath (the usual OS limit, cf. Linux MAXSYMLINKS=40):
// a symlink loop or an over-long chain is an error, never unbounded
// recursion.
const maxSymlinkDepth = 40

// resolveConfigPath returns the canonical file a config path refers
// to: symlinks in the final component and in parent directories are
// resolved (EvalSymlinks); a dangling symlink resolves to its target
// path so a fresh install through a pre-created link creates the
// target, not a replacement for the link. A path that does not exist
// at all resolves its parent directory and keeps its base name.
// Chasing more than maxSymlinkDepth dangling links (a loop, or a
// chain no OS would follow either) is an error.
func resolveConfigPath(abs string) (string, error) {
	for depth := 0; ; depth++ {
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			return resolved, nil
		}
		target, err := os.Readlink(abs)
		if err != nil {
			dir, base := filepath.Dir(abs), filepath.Base(abs)
			if resolvedDir, derr := filepath.EvalSymlinks(dir); derr == nil {
				return filepath.Join(resolvedDir, base), nil
			}
			return abs, nil
		}
		if depth >= maxSymlinkDepth {
			return "", fmt.Errorf("resolving %s: too many levels of symbolic links (over %d)", abs, maxSymlinkDepth)
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(abs), target)
		}
		abs = filepath.Clean(target)
	}
}

// Load reads oauth_config.json and env vars. It fails fast: a corrupt or
// unreadable config file, an undecryptable client_secret, or secrets that
// cannot be persisted are startup errors, never silent fallbacks — running
// with ephemeral keys would make stored OAuth tokens unreadable after the
// next restart. A missing config file is fine (fresh install); defaults and
// environment variables apply, and ensureSecrets creates the file.
func Load(cfgPath string) (*Config, error) {
	cfg, err := loadCommon(cfgPath, false, false)
	if err != nil {
		return nil, err
	}
	if err := cfg.ensureSecrets(); err != nil {
		return nil, fmt.Errorf("persisting generated secrets to %s: %w", cfg.path, err)
	}
	return cfg, nil
}

// LoadRecovery loads the config for the set-password recovery CLI. It
// is deliberately more tolerant than Load: legacy value shapes are
// migrated with warnings, a stored client_secret/totp_secret that
// cannot be decrypted (e.g. the token key was lost) is reported and
// preserved rather than fatal, and no keys are minted or persisted
// until the operator actually sets a password. This keeps password
// recovery working on exactly the broken configs that need it.
func LoadRecovery(cfgPath string) (*Config, error) {
	return loadCommon(cfgPath, false, true)
}

func loadCommon(cfgPath string, strictTrial, recovery bool) (*Config, error) {
	cfg := &Config{
		strictTrial:    strictTrial,
		recovery:       recovery,
		mu:             &sync.RWMutex{},
		writeMu:        &sync.Mutex{},
		tokenMu:        &sync.Mutex{},
		revokedJTIs:    map[string]int64{},
		secretKey:      "SUPER_SECRET_SECURITY_KEY_CHANGE_ME",
		rootFolderID:   "YOUR_SHARED_ROOT_FOLDER_ID_HERE",
		adminUsername:  "admin",
		maxUploadBytes: 16 * 1024 * 1024 * 1024,
		uploadTmpDir:   "/tmp",
	}
	// PORT/BIND_ADDR/APP_DOMAIN are canonicalized exactly once, here,
	// through the shared validator; every consumer (listener,
	// loopback origins, host checks) sees the canonical form. A
	// strict trial load (backup import) must not fail on the live
	// process's network env, so it falls back to defaults there —
	// the trial config's network fields are never used.
	port, bindAddr, appDomain, netErr := canonicalNetworkEnv()
	if netErr != nil {
		if !strictTrial {
			return nil, netErr
		}
		port, bindAddr, appDomain = "3098", "127.0.0.1", "example.com"
	}
	cfg.port, cfg.bindAddr, cfg.appDomain = port, bindAddr, appDomain
	// example.com (and its subdomains) is the reserved placeholder
	// default, never a real deployment domain: even when APP_DOMAIN
	// is explicitly set to it, it must not be trusted for
	// redirect-host enforcement, admin-domain-only or origin/host
	// checks — trusting it would bless hosts under a domain nobody
	// here owns. AppDomain still reports it (display/API-host
	// default); trust decisions use AppDomainSet/TrustedAppDomain.
	cfg.appDomainSet = TrimIdentifier(os.Getenv("APP_DOMAIN")) != "" && netErr == nil &&
		!isExampleAppDomain(appDomain)
	if v := TrimIdentifier(os.Getenv("TRUST_CF_CONNECTING_IP")); v != "" {
		if parsed, ok := parseBoolStrict(v); ok {
			cfg.trustCFConnectingIP = parsed
		}
	}
	if !strictTrial {
		if err := validateEnv(); err != nil {
			return nil, err
		}
	}
	cfg.apiHost = "api." + cfg.appDomain
	abs, err := filepath.Abs(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("config path %q: %w", cfgPath, err)
	}
	// Resolve a symlinked config path ONCE, here: every later read
	// and atomic write then goes through the target file, instead
	// of the first persist rename replacing the symlink itself
	// with a regular file and silently forking the configuration
	// (the target keeps the old state, the link path the new).
	resolvedPath, rerr := resolveConfigPath(abs)
	if rerr != nil {
		return nil, rerr
	}
	cfg.path = resolvedPath
	// Static assets and the default credentials/ live next to the binary
	// (or $BASE_DIR), not next to the config file.
	cfg.baseDir = envPath("BASE_DIR")
	if cfg.baseDir == "" {
		if exe, eerr := os.Executable(); eerr == nil {
			exeDir := filepath.Dir(exe)
			if _, serr := os.Stat(filepath.Join(exeDir, "static")); serr == nil {
				cfg.baseDir = exeDir
			} else {
				cfg.baseDir, _ = os.Getwd()
			}
		} else {
			cfg.baseDir, _ = os.Getwd()
		}
	}
	cfg.staticDir = filepath.Join(cfg.baseDir, "static")
	cfg.credentialsDir = envPath("CREDENTIALS_DIR")
	if cfg.credentialsDir == "" {
		cfg.credentialsDir = filepath.Join(cfg.baseDir, "credentials")
	}
	// Crash recovery for an interrupted backup import: a journal
	// left in "prepared" phase means the process died mid-import
	// (config/tokens/service accounts may be a mix of old and
	// restored); roll back to the journal's pre-import snapshot
	// before loading anything. A "committed" journal only needs
	// cleanup. Strict trial loads (backup validation on a temp
	// file) never recover — they must not touch live state.
	if !strictTrial {
		// Recovery mutates the credentials directory (token store,
		// service accounts), so it runs under the credentials lock
		// — acquired here, before the server's own credentials
		// lock, and released after recovery; a second process
		// sharing the credentials directory (different config)
		// holding that lock makes recovery refuse instead of
		// clobbering its live token/SA state.
		recovery, err := recoverPendingImportUnderCredentialsLock(cfg.path, cfg.credentialsDir)
		if err != nil {
			return nil, err
		}
		// Startup cleanup failure is not log-only: surface it
		// through health/settings (journal_cleanup_pending /
		// journal_pending) so a secret-bearing journal left
		// behind is visible in the panel, and a non-durable
		// marker blocks mutations like any prepared journal.
		cfg.journalCleanupPending = recovery.cleanupPending
		cfg.journalPending = recovery.pending
	}
	if err := cfg.loadConfigFile(); err != nil {
		return nil, err
	}
	// Stale .bak cleanup: a crash between a persist's .bak write
	// and its verified removal (or a landed rename whose
	// discharge never ran) leaves oauth_config.json.bak holding
	// every secret the config holds, and the pending-removal
	// flag is process-local, so without this the copy would
	// linger across restarts indefinitely. Only when the main
	// config loaded validly is the .bak provably stale — it is
	// this app's own copy name, overwritten and removed by
	// ordinary persists, never an operator archive (keep manual
	// backups under a different name). A missing main config
	// with a .bak present is refused instead of minting fresh
	// keys over it (see cleanStaleBakAtLoad); a corrupt main
	// config already failed above with the .bak preserved for
	// manual recovery. Strict trial loads never touch the
	// filesystem, and a pending/cleanup-pending import journal
	// owns the .bak copies until its recovery resolves.
	if !strictTrial && !cfg.journalPending && !cfg.journalCleanupPending {
		if err := cfg.cleanStaleBakAtLoad(); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// cleanStaleBakAtLoad removes a stale oauth_config.json.bak
// after a valid main config load, or refuses startup when the
// main config is missing but a .bak exists. Removal failure is
// not fatal (the main config is valid): the copy is tightened
// to 0600 and pendingBakRemoval is set so the next persist —
// including a no-op save, via needsRepairLocked — retries the
// verified removal. Runs before the Config is shared.
func (c *Config) cleanStaleBakAtLoad() error {
	bakPath := c.path + ".bak"
	info, err := os.Lstat(bakPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		c.warnf("could not check for a stale oauth_config.json.bak (%s); it may contain secrets — remove it manually if present", errForLog(err))
		c.pendingBakRemoval = true
		return nil
	}
	if !c.fileExists {
		if info.Mode().IsRegular() {
			// The main config is gone but its secret-bearing
			// copy remains: minting fresh keys here would
			// brick every token sealed under the .bak keys
			// and orphan the copy. There is no automatic
			// restore — the operator decides whether the
			// deletion was intentional.
			return fmt.Errorf("%s is missing but %s exists; refusing to mint fresh keys over it — restore the .bak copy to %s if the deletion was accidental, or remove %s deliberately and restart for a fresh install", c.path, bakPath, c.path, bakPath)
		}
		c.warnf("oauth_config.json.bak exists and is not a regular file; leaving it in place — inspect and remove it manually")
		c.pendingBakRemoval = true
		return nil
	}
	if !info.Mode().IsRegular() {
		c.warnf("oauth_config.json.bak exists and is not a regular file; leaving it in place — inspect and remove it manually")
		c.pendingBakRemoval = true
		return nil
	}
	_ = os.Chmod(bakPath, 0o600)
	if err := os.Remove(bakPath); err != nil {
		c.warnf("could not remove stale oauth_config.json.bak (%s); it contains secrets and removal retries on the next config write", errForLog(err))
		c.pendingBakRemoval = true
		return nil
	}
	log.Printf("WARNING: config: removed stale oauth_config.json.bak left by an interrupted config write (the main config loaded validly)")
	if err := configSyncDirFn(filepath.Dir(c.path)); err != nil {
		// The removal may not survive a crash; the next
		// persist must re-confirm (discharge treats an absent
		// .bak as removed) before reporting success.
		c.warnf("removed stale oauth_config.json.bak but could not fsync the config directory (%s); durability confirmation retries on the next config write", errForLog(err))
		c.durabilityPending = true
		c.pendingBakRemoval = true
	}
	return nil
}

// LoadStrict trial-loads a config file for backup import validation. It
// never mints keys and never writes the file: a config missing a usable
// secret_key/token_encryption_key is an error, not an invitation to
// generate fresh keys that would make the backup's tokens undecryptable.
// Environment secret overrides are ignored so the backup's own keys are
// validated. The returned Config is throwaway; only its error (and, for
// the caller, the validated values) matter.
func LoadStrict(cfgPath string) (*Config, error) {
	cfg, err := loadCommon(cfgPath, true, false)
	if err != nil {
		return nil, err
	}
	if cfg.secretKey == "" || cfg.secretKey == "SUPER_SECRET_SECURITY_KEY_CHANGE_ME" ||
		len(cfg.secretKey) < 32 {
		return nil, fmt.Errorf("config has no usable secret_key (minimum 32 characters)")
	}
	if len(cfg.tokenKey) < 32 {
		// Refusing here is safe: LoadStrict only trial-loads a
		// backup being imported (a NEW config for this
		// install), and backup validation already requires
		// >=32 — no existing install is locked out by it.
		// The live load path only warns (loadConfigFile).
		return nil, fmt.Errorf("config has no usable token_encryption_key (minimum 32 characters)")
	}
	return cfg, nil
}

// warnf records and logs a tolerant-migration warning. Legacy config
// shapes are migrated, never silently: every coercion is announced.
// The message is capped: several warnings quote a file-derived
// value with %q (admin_username, primary_download_account,
// admin_domain_only), and a hand-edited config value can be
// arbitrarily long — escaped against log forging, but uncapped
// it would bloat both the log line and the stored warning.
func (c *Config) warnf(format string, args ...interface{}) {
	c.warnfKey("", format, args...)
}

// warnfKey records a warning under the config key it concerns so a
// later reseal/rotation of that key can clear exactly the stale
// warning instead of leaving it exposed for the process lifetime.
// Callers must never format a stored value into a warning: warnings
// are returned to an authenticated session via GET settings, and a
// numeric/legacy secret or a URL with userinfo must not be quoted
// there (or in the log). Key names and fixed explanations only.
func (c *Config) warnfKey(key, format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if runes := []rune(msg); len(runes) > 512 {
		msg = fmt.Sprintf("%s… (%d chars total)", string(runes[:512]), len(runes))
	}
	c.warnings = append(c.warnings, configWarning{key: key, msg: msg})
	log.Printf("WARNING: config: %s", msg)
}

func (c *Config) warningsLocked() []string {
	out := make([]string, 0, len(c.warnings))
	for _, w := range c.warnings {
		out = append(out, w.msg)
	}
	return out
}

// clearWarningsLocked drops warnings for the named keys after the
// underlying value has been resealed, rotated or repaired and that
// change has persisted. Must hold c.mu (load/ensureSecrets run
// before sharing, where the same invariant holds by construction).
func (c *Config) clearWarningsLocked(keys ...string) {
	if len(keys) == 0 || len(c.warnings) == 0 {
		return
	}
	drop := make(map[string]bool, len(keys))
	for _, k := range keys {
		drop[k] = true
	}
	kept := c.warnings[:0]
	for _, w := range c.warnings {
		if !drop[w.key] {
			kept = append(kept, w)
		}
	}
	c.warnings = kept
}

// Warnings returns the migration warnings from the last load.
func (c *Config) Warnings() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.warningsLocked()
}

// validateEnv fails loudly on invalid environment values instead of
// silently falling back to defaults (a typo'd ACCOUNT_STORAGE_CAP_BYTES
// must not quietly become 13 GiB). Every error names the variable.
// A whitespace/U+FEFF-only value counts as unset for every
// non-secret variable below, matching how the overrides are
// applied (TrimIdentifier): `FOO=' '` — or a stray BOM — in a unit
// file or compose env must not brick startup. The one exception
// is the secret TOKEN_ENCRYPTION_KEY, whose value is never
// trimmed: a padded secret is used verbatim, padding included —
// only a value with nothing but whitespace/U+FEFF in it counts
// as unset, like every other variable.
func validateEnv() error {
	// PORT/BIND_ADDR/APP_DOMAIN share loadCommon's canonicalizer, so
	// validation and the stored values can never disagree.
	if _, _, _, err := canonicalNetworkEnv(); err != nil {
		return err
	}
	if v := TrimIdentifier(os.Getenv("ADMIN_DOMAIN_ONLY")); v != "" {
		if _, ok := parseBoolStrict(v); !ok {
			return fmt.Errorf("ADMIN_DOMAIN_ONLY is invalid: must be a boolean (1/true/yes/on/y/t/enabled or 0/false/no/off/n/f/disabled)")
		}
	}
	if v := TrimIdentifier(os.Getenv("TRUST_CF_CONNECTING_IP")); v != "" {
		if _, ok := parseBoolStrict(v); !ok {
			return fmt.Errorf("TRUST_CF_CONNECTING_IP is invalid: must be a boolean (1/true/yes/on/y/t/enabled or 0/false/no/off/n/f/disabled; set 1 only when Cloudflare itself terminates the connection and overwrites the header)")
		}
	}
	if v := TrimIdentifier(os.Getenv("ACCOUNT_STORAGE_CAP_BYTES")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("ACCOUNT_STORAGE_CAP_BYTES is invalid: must be a non-negative integer (0 = unlimited)")
		}
	}
	if v := TrimIdentifier(os.Getenv("MAX_UPLOAD_BYTES")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return fmt.Errorf("MAX_UPLOAD_BYTES is invalid: must be a positive integer")
		}
	}
	for _, name := range []string{"BACKEND_URL", "AUTH_URL"} {
		if v := TrimIdentifier(os.Getenv(name)); v != "" {
			if _, err := CanonicalOriginURL(v); err != nil {
				return fmt.Errorf("%s is invalid: %v", name, err)
			}
		}
	}
	if v := os.Getenv("TOKEN_ENCRYPTION_KEY"); TrimIdentifier(v) != "" &&
		(len(v) < 32 || crypto.WeakSecretKey(v)) {
		// Warn strongly, never refuse: an existing install
		// sealed under this key must keep starting (refusing
		// would lock it out of its own token store with no
		// in-band recovery). A NEW key should be generated:
		// 64 hex characters, as minted on fresh installs.
		log.Printf("WARNING: TOKEN_ENCRYPTION_KEY is shorter than 32 characters or looks low-entropy/human-chosen; it is brute-forceable against leaked ciphertexts. A backup carrying it can still be exported for migration, but importing a backup with a short/weak token_encryption_key is rejected, so replace it with a generated key of at least 32 random characters (64 hex) and reconnect accounts, since rotating it makes stored tokens undecryptable.")
	}
	return nil
}

// LockWrites acquires the config write mutex and returns the unlock
// function. Backup import/export hold it across the whole
// config+tokens replacement/snapshot so settings/TOTP/session writes
// cannot interleave. While holding it, use only the *Locked variants
// (ReloadFromDiskLocked, SetSessionVersionLocked); the plain mutators
// would deadlock trying to take writeMu again.
func (c *Config) LockWrites() func() {
	c.writeMu.Lock()
	return c.writeMu.Unlock
}

// LockWritesContext is LockWrites that abandons the wait when ctx
// is cancelled (client disconnect), so a queued backup handler does
// not later consume a TOTP code or mutate state for a caller that
// is already gone. sync.Mutex has no cancellable wait, so this
// polls TryLock on a short timer; contention windows are handler
// critical sections, not long sleeps.
func (c *Config) LockWritesContext(ctx context.Context) (func(), error) {
	return lockMutexContext(ctx, c.writeMu)
}

// LockTokensContext is LockTokens with the same cancellation
// semantics as LockWritesContext.
func (c *Config) LockTokensContext(ctx context.Context) (func(), error) {
	return lockMutexContext(ctx, c.tokenMu)
}

func lockMutexContext(ctx context.Context, mu *sync.Mutex) (func(), error) {
	if mu.TryLock() {
		return mu.Unlock, nil
	}
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			if mu.TryLock() {
				return mu.Unlock, nil
			}
		}
	}
}

// LockTokens acquires the shared token-store mutex and returns the
// unlock function. Backup export/import hold it (after LockWrites)
// across the whole snapshot/replacement so connect/delete/refresh
// token mutations cannot interleave; the drive pool's token writers
// take it for each mutation.
func (c *Config) LockTokens() func() {
	c.tokenMu.Lock()
	return c.tokenMu.Unlock
}

// TryLockTokens is LockTokens without blocking; ok=false when a
// backup/token mutation already holds it. Opportunistic work (the
// plaintext-token migration in pool.Load) uses it so it can never
// deadlock against a backup import holding the lock while waiting
// for the pool load mutex.
func (c *Config) TryLockTokens() (func(), bool) {
	if c.tokenMu.TryLock() {
		return c.tokenMu.Unlock, true
	}
	return nil, false
}

type tokenLockHeldKey struct{}

// WithTokenLockHeld marks a context as already holding LockTokens, so
// pool.Load's plaintext-migration step (EnsureTokensEncrypted) does
// not deadlock trying to take the lock the backup handler holds.
func WithTokenLockHeld(ctx context.Context) context.Context {
	return context.WithValue(ctx, tokenLockHeldKey{}, true)
}

// TokenLockHeld reports whether ctx carries the WithTokenLockHeld mark.
func TokenLockHeld(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	held, _ := ctx.Value(tokenLockHeldKey{}).(bool)
	return held
}

// TokenKeyFromEnv reports whether the effective token encryption key
// came from TOKEN_ENCRYPTION_KEY rather than the config file. Such a
// key is never persisted, so a backup export cannot include it.
func (c *Config) TokenKeyFromEnv() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.envTokenKey
}

// EnvLockedKeys lists settings currently overridden by environment
// variables; edits to them in the panel do not take effect (and are not
// persisted) until the variable is unset.
func (c *Config) EnvLockedKeys() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.envLockedKeysLocked()
}

// envLockedKeysLocked is EnvLockedKeys for a caller already holding mu.
func (c *Config) envLockedKeysLocked() []string {
	var out []string
	if c.envTokenKey {
		out = append(out, "token_encryption_key")
	}
	if c.envAdminDomainOnly {
		out = append(out, "admin_domain_only")
	}
	if c.envBackendURL {
		out = append(out, "backend_url")
	}
	if c.envAuthURL {
		out = append(out, "auth_url")
	}
	if c.envCap {
		out = append(out, "account_storage_cap_bytes")
	}
	return out
}

// decodeRawObject parses a JSON object preserving numbers exactly
// (UseNumber) so unknown keys — including big integers Go does not
// model — round-trip byte-for-byte through a rewrite instead of being
// mangled by float64.
func decodeRawObject(data []byte) (map[string]interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	raw := map[string]interface{}{}
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, fmt.Errorf("top level is not a JSON object")
	}
	// dec.More() is not a trailing-data check: after a complete
	// top-level value it reports false for trailing "]"/"}"
	// garbage. Require EOF on the next token instead.
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data after JSON object")
	}
	return raw, nil
}

// checkConfigRawKeys refuses config file bytes whose object keys —
// at any depth — a map decode would silently collapse or rename:
// duplicate keys (including escaped spellings of the same key),
// keys that are not valid UTF-8, and keys carrying unpaired
// surrogate escapes (both repaired to U+FFFD by the decoder, so the
// entry would be rewritten under a different name, and two such
// keys collapse into one). persistLocked rewrites the whole file
// from the decoded map, so without this check the first settings
// save after a hand edit with such keys would silently drop or
// rename entries (unknown keys included). Loading stays tolerant
// (backup export refuses such a file with its own message); the
// persist itself refuses loudly and leaves the file untouched.
func checkConfigRawKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	return checkConfigValueKeys(dec, data)
}

// checkConfigValueKeys consumes one JSON value, checking every
// object key inside it.
func checkConfigValueKeys(dec *json.Decoder, data []byte) error {
	token, err := dec.Token()
	if err != nil {
		return nil // syntax errors are the caller's decode to report
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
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
			if raw := rawConfigKeyToken(data, dec.InputOffset()); raw != nil {
				if !utf8.Valid(raw) {
					return fmt.Errorf("oauth_config.json key %q is not valid UTF-8; refusing to persist because JSON decoding would repair it to U+FFFD and rewrite the entry under a different name — rename the key in oauth_config.json to a valid UTF-8 name and retry", string(raw))
				}
				if hasUnpairedSurrogateEscape(raw) {
					return fmt.Errorf("oauth_config.json key %s contains an unpaired surrogate escape; refusing to persist because JSON decoding would repair it to U+FFFD and rewrite the entry under a different name — rename the key in oauth_config.json and retry", string(raw))
				}
			}
			if seen[key] {
				return fmt.Errorf("oauth_config.json has a duplicate key %q; refusing to persist because decoding would collapse the duplicates into a single entry and silently drop one — remove or rename the duplicate key in oauth_config.json and retry", key)
			}
			seen[key] = true
			if err := checkConfigValueKeys(dec, data); err != nil {
				return err
			}
		}
		_, _ = dec.Token() // closing '}'
	case '[':
		for dec.More() {
			if err := checkConfigValueKeys(dec, data); err != nil {
				return err
			}
		}
		_, _ = dec.Token() // closing ']'
	}
	return nil
}

// rawConfigKeyToken returns the raw bytes of the JSON string token
// ending at offset end (just past its closing quote), or nil.
func rawConfigKeyToken(data []byte, end int64) []byte {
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

// hasUnpairedSurrogateEscape reports whether the raw JSON string
// token contains a \\uXXXX surrogate escape that is not half of a
// well-formed pair (the decoder repairs each to U+FFFD).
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

func (c *Config) loadConfigFile() error {
	raw := map[string]interface{}{}
	data, err := readFileCapped(c.path, maxConfigFileBytes)
	switch {
	case err == nil:
		parsed, perr := decodeRawObject(data)
		if perr != nil {
			return fmt.Errorf("parsing %s: %w", c.path, perr)
		}
		raw = parsed
		c.fileHash, c.fileExists = configFileHash(data), true
		c.fileCanonical = canonicalJSONValue(raw)
		c.fileRawKeysClean = false
	case os.IsNotExist(err):
		c.fileHash, c.fileExists, c.fileCanonical = "", false, ""
		c.fileRawKeysClean = false

		// Fresh install: defaults + environment apply; ensureSecrets
		// creates the file with generated keys.
	default:
		return fmt.Errorf("reading %s: %w", c.path, err)
	}

	// Known keys: legacy shapes are migrated tolerantly with a warning
	// (a number where a string belongs, a float cap, "yes"/1 booleans),
	// but structurally confused values (objects/arrays) and corrupt
	// security counters are startup errors, never silent fallbacks
	// that would resurrect revoked sessions or replayed codes.
	// Unknown keys are preserved untouched by persistLocked.
	var typeErr error
	setStr := func(dst *string, key string) {
		v, present := raw[key]
		if !present || typeErr != nil {
			return
		}
		switch str := v.(type) {
		case string:
			*dst = str
		case nil:
			c.warnfKey(key, "%s is null; ignoring it", key)
		case json.Number:
			c.warnfKey(key, "%s is a number, not a string; migrating it to a string (value redacted)", key)
			*dst = str.String()
		case bool:
			c.warnfKey(key, "%s is a boolean, not a string; migrating it", key)
			*dst = strconv.FormatBool(str)
		default:
			typeErr = fmt.Errorf("%s must be a string", key)
		}
	}

	// tolerantInt64 parses integer counters (session_version,
	// totp_last_counter, account_storage_cap_bytes), accepting legacy
	// float/string spellings with a warning. Range checks are the
	// caller's: session_version is bounded by MaxSessionVersion (the
	// same bound backup import enforces, so neither path can install
	// a version the other rejects), the cap may be fractional bytes.
	tolerantInt64 := func(key string) (int64, bool, error) {
		v, present := raw[key]
		if !present || v == nil {
			return 0, false, nil
		}
		parseFloat := func(f float64) (int64, error) {
			if math.IsNaN(f) || math.IsInf(f, 0) || f > 1<<62 || f < -(1<<62) {
				return 0, fmt.Errorf("%s is out of range", key)
			}
			rounded := math.Round(f)
			if rounded != f {
				c.warnfKey(key, "%s is fractional; rounding it to an integer", key)
			}
			if f < 0 && rounded == 0 {
				// -0.4 must stay negative for the caller's range
				// check, not round into a valid 0 (cap 0 = unlimited).
				return -1, nil
			}
			return int64(rounded), nil
		}
		switch n := v.(type) {
		case json.Number:
			if parsed, err := n.Int64(); err == nil {
				return parsed, true, nil
			}
			f, err := n.Float64()
			if err != nil {
				return 0, true, fmt.Errorf("%s must be a number", key)
			}
			parsed, err := parseFloat(f)
			return parsed, true, err
		case string:
			trimmed := strings.TrimSpace(n)
			if parsed, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
				c.warnfKey(key, "%s is a string; migrating it to a number", key)
				return parsed, true, nil
			}
			if f, err := strconv.ParseFloat(trimmed, 64); err == nil {
				c.warnfKey(key, "%s is a numeric string; migrating it to a number", key)
				parsed, err := parseFloat(f)
				return parsed, true, err
			}
			return 0, true, fmt.Errorf("%s must be a non-negative integer", key)
		default:
			return 0, true, fmt.Errorf("%s must be a non-negative integer", key)
		}
	}

	setStr(&c.clientID, "client_id")
	setStr(&c.clientSecret, "client_secret")
	// Key for encrypting OAuth tokens at rest (drive/tokens.go). Derived from
	// this value; rotating it makes stored tokens undecryptable.
	setStr(&c.tokenKey, "token_encryption_key")
	setStr(&c.redirectURI, "redirect_uri")
	setStr(&c.secretKey, "secret_key")
	setStr(&c.adminPasswordHash, "admin_password_hash")
	setStr(&c.adminUsername, "admin_username")
	setStr(&c.totpSecret, "totp_secret")
	setStr(&c.rootFolderID, "root_folder_id")
	setStr(&c.primaryDownloadAccount, "primary_download_account")
	setStr(&c.backendURL, "backend_url")
	setStr(&c.authURL, "auth_url")
	if typeErr != nil {
		return typeErr
	}
	// A short stored secret_key is a startup error, not a silent
	// weak JWT signing key (backup validation already requires
	// >=32, so such an install could never export a restorable
	// backup either). Missing/placeholder keys are minted by
	// ensureSecrets as before. Recovery (set-password) is exempt:
	// it must load exactly this broken config, and SetAdminPassword
	// rotates a short key in the same persist.
	if c.secretKey != "" && c.secretKey != "SUPER_SECRET_SECURITY_KEY_CHANGE_ME" &&
		len(c.secretKey) < 32 {
		if !c.recovery {
			return fmt.Errorf("secret_key in %s is too short (minimum 32 characters); refusing to start with a weak session signing key — run `drivestash set-password` to reset the admin password, which rotates secret_key to a fresh 64-character key (revoking all sessions), or replace secret_key in the config file with a random value of at least 32 characters and restart", c.path)
		}
		c.warnfKey("secret_key", "secret_key is too short (minimum 32 characters); set-password will rotate it")
	}
	c.fileTokenKey = c.tokenKey
	// Sanitize identity/routing fields a legacy config may have left
	// broken; each repair is announced, none is silent.
	// The non-secret identifier fields are whitespace-trimmed exactly
	// as the settings/OAuth write paths trim them: a hand-edited
	// " <root-id> " otherwise never matches a Drive folder (every
	// listing/ancestry check fails) and a padded client_id is sent
	// to Google verbatim while backup export refuses it. Secrets
	// (client_secret, secret_key, token_encryption_key, totp_secret,
	// admin_password_hash) are deliberately NOT trimmed — whitespace
	// there is part of the value. primary_download_account and the
	// URL fields are normalized just below.
	for _, field := range []struct {
		name string
		dst  *string
	}{
		{"admin_username", &c.adminUsername},
		{"client_id", &c.clientID},
		{"root_folder_id", &c.rootFolderID},
	} {
		if trimmed := TrimIdentifier(*field.dst); trimmed != *field.dst {
			c.warnfKey(field.name, "%s had surrounding whitespace; trimming it", field.name)
			*field.dst = trimmed
		}
	}
	// Internal U+FEFF survives TrimIdentifier and no validator
	// charset accepts it (settings/backup reject it outright);
	// at load it is repaired loudly like the other unusable
	// values below instead of installing an identifier the UI
	// can never reproduce.
	if strings.Contains(c.clientID, "\uFEFF") {
		c.warnfKey("client_id", "client_id contains an internal U+FEFF; clearing it")
		c.clientID = ""
	}
	if strings.Contains(c.rootFolderID, "\uFEFF") {
		c.warnfKey("root_folder_id", "root_folder_id contains an internal U+FEFF; using the placeholder until it is set in Settings")
		c.rootFolderID = ""
	}
	if c.adminUsername == "" || strings.ContainsAny(c.adminUsername, " \t\r\n\uFEFF") {
		c.warnfKey("admin_username", "admin_username is unusable; resetting it to \"admin\" (value redacted)")
		c.adminUsername = "admin"
	}
	if c.rootFolderID == "" {
		c.warnfKey("root_folder_id", "root_folder_id is empty; using the placeholder until it is set in Settings")
		c.rootFolderID = "YOUR_SHARED_ROOT_FOLDER_ID_HERE"
	}
	// Pool emails are canonical lowercase; a hand-edited
	// " User@Example.com " must still match its pooled client
	// (settings and backup install normalize the same way).
	c.primaryDownloadAccount = strings.ToLower(TrimIdentifier(c.primaryDownloadAccount))
	if c.primaryDownloadAccount != "" && (!strings.Contains(c.primaryDownloadAccount, "@") || strings.Contains(c.primaryDownloadAccount, "\uFEFF")) {
		c.warnfKey("primary_download_account", "primary_download_account is not an email address; clearing it (value redacted)")
		c.primaryDownloadAccount = ""
	}
	// Stored URLs go through the same canonicalizer as env/settings
	// values, so a hand-edited file cannot install a spelling (spaces,
	// userinfo, bad port, uppercase host) the panel would reject or
	// that origin trust would read differently.
	for _, field := range []struct {
		name string
		dst  *string
	}{{"backend_url", &c.backendURL}, {"auth_url", &c.authURL}} {
		if TrimIdentifier(*field.dst) == "" {
			*field.dst = ""
			continue
		}
		canon, err := CanonicalOriginURL(*field.dst)
		if err != nil {
			c.warnfKey(field.name, "%s is not a valid http(s) URL (%s); clearing it", field.name, errForLog(err))
			*field.dst = ""
		} else {
			*field.dst = canon
		}
	}
	if TrimIdentifier(c.redirectURI) == "" {
		c.redirectURI = ""
	} else if canon, err := CanonicalRedirectURL(c.redirectURI); err != nil {
		c.warnfKey("redirect_uri", "redirect_uri is not a valid redirect URI (%s); clearing it", errForLog(err))
		c.redirectURI = ""
	} else if c.appDomainSet && !RedirectURIHostMatchesAppDomain(canon, c.appDomain) {
		// APP_DOMAIN is explicitly configured, so a redirect URI
		// on some other host would send the OAuth callback (and
		// its code) to a host this install does not claim to be.
		// Clear it like other unusable stored values; the operator
		// re-enters a redirect under APP_DOMAIN in Settings.
		// Loopback dev redirects stay allowed (helper above).
		c.warnfKey("redirect_uri", "redirect_uri host does not match APP_DOMAIN or a subdomain of it; clearing it — set a redirect URI under APP_DOMAIN in Settings")
		c.redirectURI = ""
	} else {
		c.redirectURI = canon
	}
	// A stored bcrypt hash outside cost 4-16 is never compared
	// against (CompareHashPassword dummy-compares and fails), so
	// login with it can never succeed — say so at load instead of
	// leaving the operator guessing; set-password is the recovery.
	if c.adminPasswordHash != "" {
		if cost, ok := crypto.BcryptCost(c.adminPasswordHash); !ok {
			c.warnfKey("admin_password_hash", "admin_password_hash is not a valid bcrypt hash; login will always fail until the password is reset with set-password")
		} else if cost < 4 || cost > 16 {
			c.warnfKey("admin_password_hash", "admin_password_hash has bcrypt cost %d, outside the accepted 4-16 range; login will always fail until the password is reset with set-password", cost)
		}
	}
	// Logout denylist (jti -> exp). Malformed entries are dropped with
	// a warning; expired ones are pruned.
	c.revokedJTIs = map[string]int64{}
	if rawDenylist, present := raw["revoked_jtis"]; present && rawDenylist != nil {
		obj, ok := rawDenylist.(map[string]interface{})
		if !ok {
			c.warnfKey("revoked_jtis", "revoked_jtis is not an object; ignoring it")
		} else {
			now := time.Now().Unix()
			for jti, v := range obj {
				var exp int64
				switch n := v.(type) {
				case json.Number:
					exp, _ = n.Int64()
				case string:
					exp, _ = strconv.ParseInt(strings.TrimSpace(n), 10, 64)
				}
				if jti == "" || len(jti) > 128 || exp <= now {
					continue
				}
				c.revokedJTIs[jti] = exp
			}
		}
	}

	// Environment overrides win over the file and are applied only after
	// the file values (ADMIN_DOMAIN_ONLY previously lost to the file).
	// A strict trial load (backup import) ignores the env secret so the
	// backup's own key is what gets validated. The secret's value
	// is never trimmed: whitespace/U+FEFF padding is part of the
	// key and is used verbatim; only the emptiness test goes
	// through TrimIdentifier, so a whitespace/FEFF-only value
	// counts as unset like every other variable.
	c.envTokenKey = false
	if !c.strictTrial {
		if env := os.Getenv("TOKEN_ENCRYPTION_KEY"); TrimIdentifier(env) != "" {
			c.tokenKey = env
			c.envTokenKey = true
			if c.fileTokenKey == "" {
				c.warnfKey("token_encryption_key", "token encryption key comes only from the TOKEN_ENCRYPTION_KEY environment variable and is not stored in the config file; removing TOKEN_ENCRYPTION_KEY will make every stored token undecryptable")
			} else if c.fileTokenKey != env {
				c.warnfKey("token_encryption_key", "TOKEN_ENCRYPTION_KEY overrides a different token_encryption_key in the config file; removing TOKEN_ENCRYPTION_KEY will change the decryption key")
			}
		}
	}

	// A short/weak token_encryption_key (file or env) is warned
	// about strongly but never refused on the live load path:
	// refusing would lock an existing install out of every
	// token sealed under it. The floor is enforced where a NEW
	// key enters — backup import validation rejects a
	// short/weak key and fresh-install minting mints 64 hex —
	// while export of a legacy weak key stays allowed so the
	// install can still be migrated off it.
	// Strict trial loads skip the warning: LoadStrict refuses
	// the short key outright, and a warning on the throwaway
	// config would only duplicate that refusal in the log.
	if !c.strictTrial && c.tokenKey != "" &&
		(len(c.tokenKey) < 32 || crypto.WeakSecretKey(c.tokenKey)) {
		c.warnfKey("token_encryption_key", "token_encryption_key is shorter than 32 characters or looks low-entropy/human-chosen; it is brute-forceable against leaked ciphertexts. A backup carrying it can still be exported for migration, but importing a backup with a short/weak token_encryption_key is rejected, so replace it with a generated key of at least 32 random characters (64 hex, as minted on fresh installs) — rotating it makes stored tokens undecryptable, so reconnect accounts after rotating")
	}

	// client_secret / totp_secret are stored encrypted at rest
	// (AES-256-GCM, same key as the token store). Legacy plaintext is
	// readable as-is and re-encrypted on the next write. An encrypted
	// value that cannot be opened means the encryption key does not
	// match the stored data: fail fast instead of silently dropping
	// the credential.
	// One AEAD for both fields (key derivation + AES schedule
	// once, not per field).
	var loadAEAD cipher.AEAD
	var loadAEADErr error
	loadAEADBuilt := false
	for _, field := range []struct {
		name          string
		binding       string
		dst           *string
		undecryptable *bool
	}{
		{"client_secret", ConfigClientSecretBinding, &c.clientSecret, &c.clientSecretUndecryptable},
		{"totp_secret", ConfigTOTPSecretBinding, &c.totpSecret, &c.totpSecretUndecryptable},
	} {
		*field.undecryptable = false
		if !crypto.IsEncryptedSecret(*field.dst) {
			continue
		}
		if !loadAEADBuilt {
			loadAEAD, loadAEADErr = crypto.NewSecretAEAD(c.secretKeyForEncryption())
			loadAEADBuilt = true
		}
		aead, aerr := loadAEAD, loadAEADErr
		if aerr == nil {
			var dec string
			// Bound open with legacy fallback: a ciphertext
			// transplanted from the other field fails both
			// attempts, while v1/v2-unbound values from older
			// installs still open and are re-sealed bound by
			// ensureSecrets/persist.
			dec, aerr = crypto.DecryptSecretBound(aead, *field.dst, field.binding)
			if aerr == nil {
				*field.dst = dec
				continue
			}
		}
		if c.recovery {
			// Recovery must not be blocked by the very breakage it
			// exists to fix: keep the ciphertext preserved on disk,
			// treat the secret as absent in memory, and say so.
			c.warnfKey(field.name, "%s cannot be decrypted with the configured keys; it is preserved on disk but unusable until the correct token_encryption_key / TOKEN_ENCRYPTION_KEY is restored", field.name)
			*field.dst = ""
			*field.undecryptable = true
			continue
		}
		hint := "the encryption key does not match the stored data"
		if c.envTokenKey {
			hint = "TOKEN_ENCRYPTION_KEY does not match the key the stored data was sealed with; restore the original TOKEN_ENCRYPTION_KEY value or unset it to use the config file key"
		} else if c.fileTokenKey == "" {
			hint = "token_encryption_key is missing from the config file; restore it, or set TOKEN_ENCRYPTION_KEY to the key the stored data was sealed with"
		}
		return fmt.Errorf("decrypting %s: %s: %w", field.name, hint, aerr)
	}

	if v, ok, err := tolerantInt64("session_version"); err != nil {
		return err
	} else if ok {
		if v < 0 || v > MaxSessionVersion {
			return fmt.Errorf("session_version %d is out of range (0-%d); refusing to start with a version backup import would reject — restore a valid config or set session_version within range (existing sessions stay revoked only if the value is not lowered)", v, MaxSessionVersion)
		}
		c.sessionVersion = v
	}
	if v, ok, err := tolerantInt64("totp_last_counter"); err != nil {
		return err
	} else if ok {
		nowCounter := time.Now().Unix() / 30
		switch {
		case v < 0 && c.strictTrial:
			return fmt.Errorf("totp_last_counter must be a non-negative integer")
		case v < 0:
			c.warnfKey("totp_last_counter", "totp_last_counter is negative; resetting it to 0")
			c.totpLastCounter = 0
		case v > nowCounter+1 && c.strictTrial:
			return fmt.Errorf("totp_last_counter is in the future")
		case v > nowCounter+1:
			// A future counter would reject every authenticator code
			// as a replay until wall-clock catches up — a lockout.
			// Clamp to now: the current step's code stays rejected,
			// the next step works.
			c.warnfKey("totp_last_counter", "totp_last_counter is in the future; clamping it to the current time step so two-factor login is not locked out")
			c.totpLastCounter = nowCounter
		default:
			c.totpLastCounter = v
		}
	}

	// admin_domain_only: localhost/IP access to the admin panel is allowed by
	// default; when true, only hosts under APP_DOMAIN can open it.
	switch v := raw["admin_domain_only"].(type) {
	case nil:
	case bool:
		c.adminDomainOnly = v
	case string:
		parsed, ok := parseBoolStrict(v)
		if !ok {
			return fmt.Errorf("admin_domain_only must be a boolean")
		}
		c.warnfKey("admin_domain_only", "admin_domain_only is a string; migrating it to a boolean (value redacted)")
		c.adminDomainOnly = parsed
	case json.Number:
		f, ferr := v.Float64()
		if ferr != nil || (f != 0 && f != 1) {
			return fmt.Errorf("admin_domain_only must be a boolean")
		}
		c.warnfKey("admin_domain_only", "admin_domain_only is a number; migrating it to a boolean (value redacted)")
		c.adminDomainOnly = f == 1
	default:
		return fmt.Errorf("admin_domain_only must be a boolean")
	}
	switch v := raw["must_change_password"].(type) {
	case nil:
	case bool:
		c.mustChangePassword = v
	default:
		return fmt.Errorf("must_change_password must be a boolean")
	}
	// Startup detection (pre-upgrade installs): a stored hash that
	// verifies against the public default password forces the
	// must-change gate immediately — including for sessions issued
	// before the upgrade — whether or not the persisted flag was
	// ever written. The override gates in memory unconditionally;
	// ensureSecrets persists the flag best-effort on Load, and any
	// later successful persist writes it too. Detection runs on
	// every load path (Load, LoadRecovery, ReloadFromDisk after a
	// backup import, LoadStrict trial) so no path can install a
	// default-password config ungated.
	c.mustChangePasswordOverride = false
	if IsDefaultAdminPasswordHash(c.adminPasswordHash) {
		// Override only: mustChangePassword stays as the file
		// had it until a persist actually writes the flag.
		c.mustChangePasswordOverride = true
		c.warnfKey("admin_password_hash", "SECURITY: the admin password is still the PUBLIC default \"ChangeMe\"; API access is gated until it is changed in Settings or with set-password")
	}
	c.envAdminDomainOnly = false
	c.envAdminDomainOnlyValue = false
	if !c.strictTrial {
		if env := TrimIdentifier(os.Getenv("ADMIN_DOMAIN_ONLY")); env != "" {
			parsed, _ := parseBoolStrict(env) // validated in validateEnv
			c.adminDomainOnly = parsed
			c.envAdminDomainOnly = true
			c.envAdminDomainOnlyValue = parsed
		}
	}

	// Cap storage per-akun: env menang atas config; 0 = unlimited.
	// Default (tidak configured di env atau config): 13 GiB — mirip the original Node version.
	if v, ok, err := tolerantInt64("account_storage_cap_bytes"); err != nil {
		return err
	} else if ok {
		if v < 0 {
			c.warnfKey("account_storage_cap_bytes", "account_storage_cap_bytes is negative; ignoring it and using the default cap")
		} else {
			c.accountStorageCapBytes = v
			c.capConfigured = true
		}
	}
	c.envCap = false
	c.envCapValue = 0
	if !c.strictTrial {
		if env := TrimIdentifier(os.Getenv("ACCOUNT_STORAGE_CAP_BYTES")); env != "" {
			if n, err := strconv.ParseInt(env, 10, 64); err == nil && n >= 0 {
				c.accountStorageCapBytes = n
				c.capConfigured = true
				c.envCap = true
				c.envCapValue = n
			}
		}
	}
	if !c.capConfigured {
		c.accountStorageCapBytes = 13 * 1024 * 1024 * 1024
		c.capConfigured = true
	}

	// MAX_UPLOAD_BYTES: the original Node version memakai `parseInt(env) || 16GiB`, jadi env 0
	// jatuh ke default. 0 bukan "unlimited" di mari untuk parity.
	if !c.strictTrial {
		if v := TrimIdentifier(os.Getenv("MAX_UPLOAD_BYTES")); v != "" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
				// Huge values clamp to effectively-unlimited
				// instead of overflowing downstream slack
				// additions (see MaxUploadBytesLimit).
				c.maxUploadBytes = clampMaxUploadBytes(n)
			}
		}
		c.uploadTmpDir = defaultString(envPath("UPLOAD_TMP_DIR"), "/tmp")
		if envPath("UPLOAD_TMP_DIR") == "" {
			// Round 33 low: staging defaults to /tmp,
			// which is RAM-backed tmpfs on many
			// systems — a large upload then consumes
			// memory, not disk, and the disk-space
			// accounting measures the tmpfs size.
			// Warn (never silently relocate: the
			// deployment may rely on /tmp).
			c.warnfKey("upload_tmp_dir", "UPLOAD_TMP_DIR is not set; uploads stage in /tmp, which is RAM-backed tmpfs on many systems. Set UPLOAD_TMP_DIR to a disk-backed directory for large uploads.")
		}
	}

	// Backend URL is optional: empty means the frontend uses its own origin,
	// so a separate API host (nginx proxy) is only needed when you want one.
	c.envBackendURL = false
	c.envAuthURL = false
	c.envBackendURLValue = ""
	c.envAuthURLValue = ""
	if !c.strictTrial {
		if env := TrimIdentifier(os.Getenv("BACKEND_URL")); env != "" {
			if canon, err := CanonicalOriginURL(env); err == nil {
				c.backendURL = canon
				c.envBackendURL = true
				c.envBackendURLValue = canon
			}
		}
		if env := TrimIdentifier(os.Getenv("AUTH_URL")); env != "" {
			if canon, err := CanonicalOriginURL(env); err == nil {
				c.authURL = canon
				c.envAuthURL = true
				c.envAuthURLValue = canon
			}
		}
	}

	// The loaded state is the durable baseline a later landed
	// write's delta is judged against.
	c.lastDurableState = c.snapshotLocked()
	// Round 36 low: never print the root folder ID to
	// the journal; configured-or-not is enough.
	if c.rootFolderID != "" {
		fmt.Println("Konfigurasi dimuat. Root folder configured.")
	} else {
		fmt.Println("Konfigurasi dimuat. Root folder not configured yet.")
	}
	if c.accountStorageCapBytes > 0 {
		fmt.Printf("Per-account storage cap active: %s (accounts stop being picked for uploads at this cap).\n", formatBytes(c.accountStorageCapBytes))
	} else {
		fmt.Println("Per-account storage cap: off (using each account's real quota).")
	}
	return nil
}

// parseBoolStrict accepts only recognized boolean spellings, including
// the legacy variants older configs and env files carry.
func parseBoolStrict(s string) (bool, bool) {
	switch strings.ToLower(TrimIdentifier(s)) {
	case "1", "true", "yes", "on", "y", "t", "enabled":
		return true, true
	case "0", "false", "no", "off", "n", "f", "disabled":
		return false, true
	}
	return false, false
}

// configFileHash fingerprints config file bytes for external-change
// detection (see the fileHash field).
func configFileHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// canonicalJSONValue returns a fixed-size fingerprint (SHA-256 hex)
// of the canonical form of a decoded JSON value (decodeRawObject
// shape: UseNumber numbers): object keys sorted, numbers in exact
// normalized decimal form (see canonicalJSONNumber) so 1, 1.0 and
// 1e0 are the same value. Two config files with equal fingerprints
// differ only in formatting. The canonical byte stream itself is
// hashed as it is written and never materialized, so the stored
// fingerprint is capped at 64 hex chars however large the file, and
// no input can amplify it: every number's canonical form is
// proportional to its own spelling (1e1000000 stays a dozen bytes —
// it is never expanded into a million-digit integer).
func canonicalJSONValue(v interface{}) string {
	// Callers pass both decoded values (json.Number) and the
	// persist path's raw map (native int64/bool/map[string]int64
	// values); writeCanonicalJSON renders both shapes to the
	// same canonical stream directly, so the fingerprint of
	// the in-memory map equals the fingerprint of the file it
	// was written to without a marshal+decode round-trip on
	// every persist.
	h := sha256.New()
	writeCanonicalJSON(h, v)
	return hex.EncodeToString(h.Sum(nil))
}

func writeCanonicalJSON(w io.Writer, v interface{}) {
	switch t := v.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		_, _ = io.WriteString(w, "{")
		for i, k := range keys {
			if i > 0 {
				_, _ = io.WriteString(w, ",")
			}
			kb, _ := json.Marshal(k)
			_, _ = w.Write(kb)
			_, _ = io.WriteString(w, ":")
			writeCanonicalJSON(w, t[k])
		}
		_, _ = io.WriteString(w, "}")
	case []interface{}:
		_, _ = io.WriteString(w, "[")
		for i, e := range t {
			if i > 0 {
				_, _ = io.WriteString(w, ",")
			}
			writeCanonicalJSON(w, e)
		}
		_, _ = io.WriteString(w, "]")
	case map[string]int64:
		// The persist path's revoked_jtis shape; must render
		// exactly like its decoded map[string]interface{}
		// form (sorted keys, canonical numbers).
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		_, _ = io.WriteString(w, "{")
		for i, k := range keys {
			if i > 0 {
				_, _ = io.WriteString(w, ",")
			}
			kb, _ := json.Marshal(k)
			_, _ = w.Write(kb)
			_, _ = io.WriteString(w, ":")
			_, _ = io.WriteString(w, canonicalJSONNumber(strconv.FormatInt(t[k], 10)))
		}
		_, _ = io.WriteString(w, "}")
	case json.Number:
		_, _ = io.WriteString(w, canonicalJSONNumber(t.String()))
	case int64:
		_, _ = io.WriteString(w, canonicalJSONNumber(strconv.FormatInt(t, 10)))
	case int:
		_, _ = io.WriteString(w, canonicalJSONNumber(strconv.Itoa(t)))
	case float64:
		// Marshal spelling first (shortest round-trip), then
		// canonicalize like a decoded json.Number of the
		// same value.
		data, _ := json.Marshal(t)
		_, _ = io.WriteString(w, canonicalJSONNumber(string(data)))
	default:
		data, _ := json.Marshal(t)
		_, _ = w.Write(data)
	}
}

// canonicalJSONNumber renders a JSON number in one exact normalized
// decimal form: sign, significant digits with leading/trailing zeros
// stripped, and a base-10 exponent ("1234500e-2", "1e1000000", "0").
// This is a purely syntactic normalization — the exponent is carried
// as an integer, never expanded — so its size is bounded by the
// input spelling (digits plus exponent digits) and equal values
// spelled differently (1, 1.0, 10e-1, 1e1000000 vs 10e999999) render
// identically. An exponent too large for int64 (more digits than any
// real config carries) falls back to a stable raw form that still
// determines the value uniquely, so distinct values never collide;
// only cross-spelling equality is given up in that absurd range.
func canonicalJSONNumber(s string) string {
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	} else {
		s = strings.TrimPrefix(s, "+")
	}
	mantissa, expText := s, ""
	if i := strings.IndexAny(s, "eE"); i != -1 {
		mantissa, expText = s[:i], s[i+1:]
	}
	intPart, fracPart := mantissa, ""
	if i := strings.IndexByte(mantissa, '.'); i != -1 {
		intPart, fracPart = mantissa[:i], mantissa[i+1:]
	}
	digits := intPart + fracPart
	sig := strings.TrimLeft(digits, "0")
	if sig == "" {
		return "0" // every spelling of zero, sign included
	}
	trailing := len(sig) - len(strings.TrimRight(sig, "0"))
	sig = sig[:len(sig)-trailing]
	// value == sig * 10^(exp - len(fracPart) + trailing)
	offset := int64(trailing - len(fracPart))
	sign := ""
	if neg {
		sign = "-"
	}
	if expText == "" {
		return sign + sig + "e" + strconv.FormatInt(offset, 10)
	}
	exp, err := strconv.ParseInt(expText, 10, 64)
	if err != nil || (offset > 0 && exp > math.MaxInt64-offset) ||
		(offset < 0 && exp < math.MinInt64-offset) {
		// Stable raw form: normalized exponent spelling plus the
		// scale offset, kept separate instead of added.
		expSign, expDigits := "", expText
		if strings.HasPrefix(expDigits, "-") {
			expSign, expDigits = "-", expDigits[1:]
		} else {
			expDigits = strings.TrimPrefix(expDigits, "+")
		}
		expDigits = strings.TrimLeft(expDigits, "0")
		if expDigits == "" {
			expSign, expDigits = "", "0"
		}
		return sign + sig + "e" + expSign + expDigits + "o" + strconv.FormatInt(offset, 10)
	}
	return sign + sig + "e" + strconv.FormatInt(exp+offset, 10)
}

// externalChangeLocked checks the on-disk config against the
// fingerprint of the file this process last loaded/persisted. A
// formatting-only rewrite (same JSON value, different bytes — an
// editor reindenting, a config-management tool normalising) is
// accepted: the fingerprint is refreshed and the caller proceeds,
// so a cosmetic touch can never brick writes or the TOTP counter
// persist. A semantic change is refused with the recovery spelled
// out. Returns the current file bytes (nil when absent). Must hold
// c.mu.
func (c *Config) externalChangeLocked() ([]byte, error) {
	data, err := readFileCapped(c.path, maxConfigFileBytes)
	switch {
	case err == nil:
		if c.fileExists && configFileHash(data) == c.fileHash {
			return data, nil
		}
		if c.fileExists && c.fileCanonical != "" {
			if parsed, perr := decodeRawObject(data); perr == nil &&
				canonicalJSONValue(parsed) == c.fileCanonical {
				// Formatting only: adopt the new bytes as the
				// fingerprint baseline and continue.
				c.fileHash = configFileHash(data)
				c.fileRawKeysClean = false
				return data, nil
			}
		}
		return nil, fmt.Errorf("oauth_config.json changed on disk since it was loaded; refusing to overwrite the external change — restart the server to load it deliberately, or restore the previous file contents and retry (a formatting-only rewrite is accepted automatically)")
	case os.IsNotExist(err):
		if c.fileExists {
			return nil, fmt.Errorf("oauth_config.json was removed on disk since it was loaded; refusing to recreate it from memory — restart the server or restore the file")
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("reading oauth_config.json: %w", err)
	}
}

// VerifyConfigFileUnchanged is the export/import fingerprint
// preflight: it fails when the config on disk no longer matches
// what this process loaded (a semantic external change), so a
// backup is never exported from — or imported over — a state the
// running server does not actually hold. Formatting-only rewrites
// pass (and refresh the fingerprint). The caller holds LockWrites.
func (c *Config) VerifyConfigFileUnchanged() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.externalChangeLocked(); err != nil {
		return err
	}
	// A backup must not be exported from — or imported over — a
	// landed-but-unconfirmed state as if it were durable, and
	// the secret-bearing .bak must not ride along unnoticed:
	// discharge first (which also refuses diverged memory).
	return c.dischargeDurabilityLocked()
}

// CompleteForReadOnly reports whether the loaded configuration is
// complete enough to serve from a read-only config directory
// (instance-lock failure warn-continue): usable secret/token keys
// and an admin password hash are present, so nothing needs minting
// or first-run setup. Writes will still fail loudly if attempted.
func (c *Config) CompleteForReadOnly() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.secretKey) >= 32 && c.secretKey != "SUPER_SECRET_SECURITY_KEY_CHANGE_ME" &&
		c.tokenKey != "" && c.adminPasswordHash != ""
}

// writeFileAtomicSync writes data to path via a unique temp file in the
// same directory, fsyncs it, renames over path, and fsyncs the
// directory so the rename itself survives a crash. The file is 0600.
// The directory must already exist: silently creating a typo'd config
// path would mint fresh secrets in the wrong place.
func writeFileAtomicSync(path string, data []byte) error {
	dir := filepath.Dir(path)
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
	// The rename is only crash-durable once the directory is
	// fsynced; a failure here means the new file may vanish (or
	// the old one reappear) after a crash, so propagate it
	// instead of reporting a durable write that is not.
	if err := configSyncDirFn(dir); err != nil {
		// The rename LANDED; only its crash-durability is in
		// doubt. Callers tracking a fingerprint of the file
		// must adopt the new content (see persistLockedMode)
		// or every later write refuses its own landed write
		// as an external change.
		return fmt.Errorf("%w: fsyncing directory %s after writing %s: %v", errRenameLandedSyncFailed, dir, filepath.Base(path), err)
	}
	return nil
}

// errRenameLandedSyncFailed marks a writeFileAtomicSync failure
// AFTER the rename landed (directory fsync): the new content is
// live on disk, it just may not survive a crash.
var errRenameLandedSyncFailed = errors.New("atomic write renamed into place but directory fsync failed")

// configSyncDirFn is the directory-fsync seam for
// writeFileAtomicSync (tests inject a post-rename failure).
var configSyncDirFn = syncDir

// RemoveAndSyncDir removes path and fsyncs its parent directory
// so the removal itself is crash-durable: without the directory
// fsync a crash can resurrect the removed file (a secret-bearing
// .bak copy, an imported config/token store a rollback deleted,
// a service account an import removed). An already-absent path
// is success, but the directory is still fsynced — durable
// ABSENCE is the contract, and an earlier removal whose entry
// was never fsynced could otherwise be resurrected by a crash.
// Windows has no directory fsync (see syncDir); the removal
// itself is the best available there.
func RemoveAndSyncDir(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("fsyncing directory %s after removing %s: %w", filepath.Dir(path), filepath.Base(path), err)
	}
	return nil
}

// syncDir fsyncs a directory so a rename/removal inside it is
// crash-durable. Windows has no directory fsync; the rename
// itself is the best available there.
func syncDir(dir string) error {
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

// ensureSecrets writes a fresh SECRET_KEY and TOKEN_ENCRYPTION_KEY to
// oauth_config.json when either is missing (same survive-restart semantics as
// the original Node version lines 105-122). Atomic via temp-file rename, file stays 0600.
// The token key encrypts the OAuth tokens in oauth_tokens.json; losing it
// makes those tokens undecryptable, so it is persisted alongside secret_key.
// A key supplied via TOKEN_ENCRYPTION_KEY is never written to the file.
// legacyTokenStoreSealedFields returns every enc:v1: secret field in
// the token store, so a missing token key can be decrypt-checked
// against secret_key before anything is minted. A missing/empty store
// yields no fields; a corrupt store is an error (minting a fresh key
// over a store we cannot even read could brick every account).
type sealedField struct{ binding, value string }

func (c *Config) legacyTokenStoreSealedFields() ([]sealedField, int, error) {
	path := filepath.Join(c.credentialsDir, "oauth_tokens.json")
	data, err := readFileCapped(path, maxTokenStoreFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, nil
		}
		return nil, 0, fmt.Errorf("reading the token store %s: %w", path, err)
	}
	var records map[string]map[string]json.RawMessage
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, 0, fmt.Errorf("the token store %s is corrupt (%v); fix or remove it before starting, refusing to mint a token key over it", path, err)
	}
	var sealed []sealedField
	for email, rec := range records {
		for _, key := range []string{"token", "refresh_token", "client_secret"} {
			var v string
			if raw, ok := rec[key]; ok && json.Unmarshal(raw, &v) == nil &&
				crypto.IsEncryptedSecret(v) {
				sealed = append(sealed, sealedField{
					binding: "drive:" + strings.ToLower(TrimIdentifier(email)) + ":" + key,
					value:   v,
				})
			}
		}
	}
	return sealed, len(records), nil
}

func (c *Config) ensureSecrets() error {
	secretOK := c.secretKey != "" && c.secretKey != "SUPER_SECRET_SECURITY_KEY_CHANGE_ME"
	tokenOK := c.tokenKey != ""
	mintedSecret, mintedToken, migratedToken := false, false, false
	if !tokenOK {
		// Legacy config without token_encryption_key. If the token
		// store holds sealed records they were sealed under
		// secret_key (the old fallback) — or under a
		// TOKEN_ENCRYPTION_KEY that has since been removed.
		// Decrypt-check with secret_key: on success persist it as
		// the token key so the store stays readable; on failure
		// stop loudly instead of minting a fresh key that would
		// make every stored token undecryptable.
		sealed, records, err := c.legacyTokenStoreSealedFields()
		if err != nil {
			return err
		}
		if len(sealed) > 0 {
			decryptable := false
			// Try the stored secret_key even if it is the known
			// placeholder: legacy installs may have sealed tokens
			// under it. On success it becomes the token key and a
			// fresh secret_key is minted below, so JWTs never stay
			// signable with the placeholder.
			if c.secretKey != "" {
				if aead, aerr := crypto.NewSecretAEAD(c.secretKey); aerr == nil {
					decryptable = true
					for _, f := range sealed {
						if _, derr := crypto.DecryptSecretBound(aead, f.value, f.binding); derr != nil {
							decryptable = false
							break
						}
					}
				}
			}
			if !decryptable {
				return fmt.Errorf("token_encryption_key is missing from %s and the %d stored OAuth account(s) cannot be decrypted with secret_key; refusing to mint a new token key that would make them undecryptable — restore token_encryption_key in the config file, or set the TOKEN_ENCRYPTION_KEY environment variable to the key the tokens were sealed with (if it was previously supplied only via TOKEN_ENCRYPTION_KEY, that variable must be restored)", c.path, records)
			}
			c.tokenKey = c.secretKey
			migratedToken = true
			c.warnfKey("token_encryption_key", "token_encryption_key was missing; the stored tokens decrypt with secret_key, so secret_key has been persisted as token_encryption_key (the two keys are now the same; reconnect accounts after rotating if you want them separated)")
			tokenOK = true
		}
	}
	if !secretOK {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return fmt.Errorf("gagal membuat secret key: %w", err)
		}
		c.secretKey = fmt.Sprintf("%x", b)
		mintedSecret = true
	}
	if !tokenOK {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return fmt.Errorf("gagal membuat token encryption key: %w", err)
		}
		c.tokenKey = fmt.Sprintf("%x", b)
		mintedToken = true
	}

	raw := map[string]interface{}{}
	data, err := readFileCapped(c.path, maxConfigFileBytes)
	var rawKeyErr error
	switch {
	case err == nil:
		rawKeyErr = checkConfigRawKeys(data)
		parsed, perr := decodeRawObject(data)
		if perr != nil {
			return perr
		}
		raw = parsed
	case os.IsNotExist(err):
		// Fresh install: create the file with both keys.
	default:
		return err
	}

	// essentialChanged: minted keys / a freshly applied default
	// password — Load must fail if these cannot be persisted, or
	// the next restart would mint different keys / lose the
	// password. bestEffortChanged: persisting the detected
	// must-change flag and proactively re-sealing legacy
	// (plaintext / v1 / v2-unbound) config secrets in bound v2
	// form — the in-memory state is already correct and gated, so
	// a write failure (read-only config dir) warns and continues
	// instead of refusing to start; the next successful persist
	// or restart retries it.
	essentialChanged, bestEffortChanged := false, false
	if c.adminPasswordHash == "" {
		// Fresh install: default admin password so the panel is
		// reachable immediately; the operator must change it.
		hash, herr := crypto.HashPassword(DefaultAdminPassword)
		if herr != nil {
			return herr
		}
		c.adminPasswordHash = hash
		c.mustChangePasswordOverride = true
		if rawKeyErr == nil {
			raw["admin_password_hash"] = hash
			raw["must_change_password"] = true
			essentialChanged = true
		}
		c.warnfKey("admin_password_hash", "SECURITY: no admin password was set, so the PUBLIC default password \"ChangeMe\" was applied — anyone who can reach this panel can sign in as admin with it until you change it in Settings or with set-password; do not expose the panel before changing it")
	} else if c.mustChangePasswordOverride {
		// Detected default password (loadConfigFile): persist the
		// flag best-effort so other tools/restarts see it even
		// before any other write. The in-memory override gates
		// regardless of whether this write lands.
		if raw["must_change_password"] != true {
			raw["must_change_password"] = true
			bestEffortChanged = true
		}
	}
	if mintedSecret {
		raw["secret_key"] = c.secretKey
		essentialChanged = true
	}
	if (mintedToken || migratedToken) && !c.envTokenKey {
		raw["token_encryption_key"] = c.tokenKey
		c.fileTokenKey = c.tokenKey
		essentialChanged = true
	}
	// Proactively migrate config secrets to bound v2 at load: the
	// in-memory values are plaintext (loadConfigFile opened any
	// legacy form), so re-seal whenever the stored form is not
	// already bound v2 for its field (plaintext, enc:v1:, or
	// v2-unbound) — or whenever a key was just minted, because a
	// value sealed under the old fallback key (secret_key, when no
	// token key existed) would be undecryptable under the new
	// token key. Already-bound values are left untouched so a
	// normal startup does not rewrite the config.
	var resealedFields []string
	// One AEAD for the reseal loop below.
	var resealAEAD cipher.AEAD
	resealAEADFor := func() (cipher.AEAD, error) {
		if resealAEAD == nil {
			var aerr error
			resealAEAD, aerr = crypto.NewSecretAEAD(c.secretKeyForEncryption())
			if aerr != nil {
				return nil, aerr
			}
		}
		return resealAEAD, nil
	}
	// Numeric/boolean spellings of the non-encrypted secret
	// fields (secret_key, token_encryption_key,
	// admin_password_hash) migrate to their string form in the
	// same best-effort persist: left as-is they stay in the file
	// in a shape other tools (and backup validation) reject,
	// and the migration warning would linger. The values
	// themselves are unchanged — these fields are stored
	// plaintext by design (they are the keys / the hash).
	for _, field := range []struct {
		key   string
		plain string
		skip  bool
	}{
		{"secret_key", c.secretKey, mintedSecret},
		{"token_encryption_key", c.fileTokenKey, c.envTokenKey || mintedToken || migratedToken},
		{"admin_password_hash", c.adminPasswordHash, false},
	} {
		if field.skip || field.plain == "" {
			continue
		}
		if _, isString := raw[field.key].(string); !isString {
			if _, present := raw[field.key]; present {
				raw[field.key] = field.plain
				resealedFields = append(resealedFields, field.key)
				bestEffortChanged = true
			}
		}
	}
	for _, field := range []struct {
		key     string
		binding string
		plain   string
	}{
		{"client_secret", ConfigClientSecretBinding, c.clientSecret},
		{"totp_secret", ConfigTOTPSecretBinding, c.totpSecret},
	} {
		if field.plain == "" {
			continue
		}
		stored, storedIsString := raw[field.key].(string)
		if !storedIsString {
			// Numeric/boolean stored form: the in-memory value
			// is the migrated string, but the file still holds
			// the secret in plaintext non-string form.
			// SecretNeedsReseal("") is false, so without this
			// the plaintext would stay until an unrelated
			// persist. Force the reseal below.
			stored = ""
			if _, present := raw[field.key]; present {
				aead, aerr := resealAEADFor()
				if aerr != nil {
					return aerr
				}
				enc, eerr := crypto.EncryptSecretBound(aead, field.plain, field.binding)
				if eerr != nil {
					return eerr
				}
				raw[field.key] = enc
				resealedFields = append(resealedFields, field.key)
				bestEffortChanged = true
				continue
			}
		}
		aead, aerr := resealAEADFor()
		if aerr != nil {
			return aerr
		}
		if !mintedToken && !mintedSecret && !crypto.SecretNeedsReseal(aead, stored, field.binding) {
			continue
		}
		enc, eerr := crypto.EncryptSecretBound(aead, field.plain, field.binding)
		if eerr != nil {
			return eerr
		}
		raw[field.key] = enc
		resealedFields = append(resealedFields, field.key)
		if mintedToken || mintedSecret {
			essentialChanged = true
		} else {
			bestEffortChanged = true
		}
	}
	if !essentialChanged && !bestEffortChanged {
		// Tighten permissions on an existing config that may predate
		// 0600 handling; it holds the keys to every stored secret.
		if info, serr := os.Stat(c.path); serr == nil && info.Mode().Perm()&0o077 != 0 {
			_ = os.Chmod(c.path, 0o600)
		}
		// A stale-.bak removal at load may still owe its
		// directory fsync / verified removal; retry it here.
		// Failure keeps the flags for the next persist, which
		// must not report success until it discharges. A
		// pending import journal owns the .bak copies, so
		// discharge must not touch them then.
		if !c.journalPending {
			if err := c.dischargeDurabilityLocked(); err != nil {
				c.warnfKey("config_secrets_reseal", "a previous config write landed but its directory fsync has not yet succeeded; durability confirmation retries on the next write (details in server log)")
			}
		}
		return nil
	}
	if c.journalPending {
		// A prepared import journal may still roll this file
		// back at restart: writing minted keys / a default
		// password / resealed secrets now would be silently
		// undone (or seal new state under keys the rollback
		// discards). Best-effort migration simply waits for
		// the restart that resolves the journal; an essential
		// change means the config is incomplete AND the
		// journal state ambiguous, so startup fails closed
		// instead of serving on either guess.
		if !essentialChanged {
			c.warnfKey("config_secrets_reseal", "could not persist must_change_password / re-sealed config secrets while a backup import journal is pending recovery; the must-change gate still applies in memory and migration retries after restart")
			return nil
		}
		return fmt.Errorf("%w; refusing to mint or persist essential config secrets until restart resolves the journal", ErrJournalPending)
	}

	if rawKeyErr != nil {
		if !essentialChanged {
			c.warnfKey("config_secrets_reseal", "could not persist must_change_password / re-sealed config secrets; the must-change gate still applies in memory and migration retries on the next write or restart (details in server log)")
			return nil
		}
		// Writing would collapse/rename the offending keys.
		return rawKeyErr
	}
	out, err := marshalIndentCapped(raw, maxConfigFileBytes)
	if err != nil {
		return err
	}
	out = append(out, '\n')
	if err := writeFileAtomicSync(c.path, out); err != nil {
		if errors.Is(err, errRenameLandedSyncFailed) {
			// The rename landed; only crash-durability is
			// unconfirmed. Adopt the fingerprint (essential
			// and best-effort alike), keep the landed state
			// in memory, and track it so the next persist —
			// even a canonical no-op — fsyncs the directory
			// before reporting success instead of succeeding
			// on a write a crash can undo, and no later write
			// can silently revert the minted/resealed state.
			c.fileHash, c.fileExists = configFileHash(out), true
			c.fileCanonical = canonicalJSONValue(raw)
			c.fileRawKeysClean = true
			if c.mustChangePasswordOverride {
				c.mustChangePassword = true
			}
			c.noteLandedLocked(c.lastDurableState)
			err = fmt.Errorf("%w: %w", ErrConfigWriteLanded, err)
		}
		if !essentialChanged {
			c.warnfKey("config_secrets_reseal", "could not persist must_change_password / re-sealed config secrets; the must-change gate still applies in memory and migration retries on the next write or restart (details in server log)")
			return nil
		}
		return err
	}
	c.fileHash, c.fileExists = configFileHash(out), true
	c.fileCanonical = canonicalJSONValue(raw)
	c.fileRawKeysClean = true
	// This write's directory fsync succeeded, confirming any
	// earlier landed rename in the same directory too.
	c.durabilityPending = false
	if c.mustChangePasswordOverride {
		// The flag write above landed; it is durable now.
		c.mustChangePassword = true
	}
	c.landedBaseState, c.landedState = nil, nil
	c.lastDurableState = c.snapshotLocked()
	if c.pendingBakRemoval {
		// A stale .bak the load cleanup could not remove:
		// this write confirmed the main file, so retry the
		// verified removal now instead of leaving the
		// secret-bearing copy for an unrelated persist.
		if err := c.dischargeDurabilityLocked(); err != nil {
			c.warnfKey("config_secrets_reseal", "could not remove a stale oauth_config.json.bak after persisting secrets; it contains secrets and removal retries on the next config write (details in server log)")
		}
	}
	// The reseal/rotation just persisted: warnings describing the
	// old stored form (numeric migration, legacy sealing, a prior
	// failed reseal persist) are stale and must not linger in
	// GET settings for the rest of the process lifetime.
	c.clearWarningsLocked(append(resealedFields, "config_secrets_reseal")...)
	if mintedSecret {
		c.clearWarningsLocked("secret_key")
	}
	if mintedToken || migratedToken {
		c.clearWarningsLocked("token_encryption_key")
	}
	if mintedSecret || mintedToken {
		fmt.Println("A new SECRET_KEY was generated automatically for JWT security.")
		fmt.Println("Token encryption key dibuat untuk enkripsi token OAuth di oauth_tokens.json.")
	}
	if migratedToken {
		fmt.Println("Legacy token store migrated: secret_key persisted as token_encryption_key.")
	}
	return nil
}

// secretKeyForEncryption returns the key used to encrypt secrets at rest:
// token_encryption_key when set, otherwise secret_key (the same derivation the
// Drive token store uses, so one key protects every stored secret).
func (c *Config) secretKeyForEncryption() string {
	if c.tokenKey != "" {
		return c.tokenKey
	}
	return c.secretKey
}

// formatBytes implements formatBytesServer (binary units, 1 decimal).
func formatBytes(n int64) string {
	if n <= 0 {
		return "unlimited"
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	var f float64 = float64(n)
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}

// Getters. Fields that ApplySettings can mutate take the read lock; the rest
// never change after Load.
func (c *Config) SecretKey() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.secretKey
}

// TokenKey returns the secret used to encrypt OAuth tokens at rest. It is
// persisted in oauth_config.json and must survive restarts; losing it makes
// the stored tokens undecryptable.
func (c *Config) TokenKey() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.tokenKey
}

func (c *Config) RootFolderID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.rootFolderID
}

func (c *Config) ClientID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.clientID
}

func (c *Config) ClientSecret() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.clientSecret
}

func (c *Config) RedirectURI() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.redirectURI
}

func (c *Config) AdminPasswordHash() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.adminPasswordHash
}

// MustChangePassword reports whether the public default password is
// still in use and API access is gated until it is changed: the
// persisted flag OR the in-memory override (detected at load, or
// forced via ForceMustChangePasswordInMemory / a failed flag
// persist). The gate clears only when the password actually
// changes to a non-default hash.
func (c *Config) MustChangePassword() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.mustChangePassword || c.mustChangePasswordOverride
}

// ForceMustChangePasswordInMemory sets the in-memory must-change
// override without attempting to persist it: the gate applies
// immediately (including to sessions issued before detection),
// and the next successful config persist also writes
// must_change_password=true. Callers that detect the default
// password at login should call this when MarkMustChangePassword
// fails (or instead of it when a write must not be attempted);
// it never fails and never clears an existing gate.
func (c *Config) ForceMustChangePasswordInMemory() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mustChangePasswordOverride = true
}

// MarkMustChangePassword persists the forced-change flag (legacy
// installs still on the public default password, detected at
// login). The in-memory override is set first and kept even if
// persisting fails, so a failed flag write never leaves the
// default password ungated; the returned error then only means
// the flag is not yet durable (the next successful persist
// writes it, and load-time detection re-derives it on restart).
func (c *Config) MarkMustChangePassword() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mustChangePasswordOverride = true
	if c.mustChangePassword {
		// Already persisted as far as memory knows — but a
		// landed-but-unconfirmed write (this flag's own, or an
		// earlier mutation's) must discharge before success is
		// reported, or a crash could undo a flag this call just
		// vouched for. A pending journal likewise means the
		// flag may be rolled back at restart.
		if c.journalPending {
			return ErrJournalPending
		}
		return c.dischargeDurabilityLocked()
	}
	c.mustChangePassword = true
	if err := c.persistLocked(); err != nil {
		if IsConfigWriteLanded(err) {
			// The flag landed on disk and stays in memory;
			// only durability confirmation is owed.
			return err
		}
		// Not durable yet; keep the override gate (above) and
		// let a later persist/restart make it durable.
		c.mustChangePassword = false
		return err
	}
	return nil
}

func (c *Config) AdminUsername() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.adminUsername
}

func (c *Config) PrimaryDownloadAccount() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.primaryDownloadAccount
}

func (c *Config) AccountStorageCapBytes() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.accountStorageCapBytes
}

// MaxUploadBytes returns the per-file upload limit, clamped to
// MaxUploadBytesLimit however the field was populated.
func (c *Config) MaxUploadBytes() int64  { return clampMaxUploadBytes(c.maxUploadBytes) }
func (c *Config) UploadTmpDir() string   { return c.uploadTmpDir }
func (c *Config) CredentialsDir() string { return c.credentialsDir }
func (c *Config) StaticDir() string      { return c.staticDir }
func (c *Config) BaseDir() string        { return c.baseDir }
func (c *Config) ConfigPath() string     { return c.path }
func (c *Config) Port() string           { return c.port }
func (c *Config) BindAddr() string       { return c.bindAddr }
func (c *Config) AppDomain() string      { return c.appDomain }

// AppDomainSet reports whether APP_DOMAIN was explicitly set in
// the environment to a real domain (vs unset, or the reserved
// example.com placeholder, which is never trusted).
func (c *Config) AppDomainSet() bool { return c.appDomainSet }

// TrustedAppDomain returns the APP_DOMAIN value trust decisions
// (host/origin checks, admin-domain-only, redirect enforcement)
// may rely on: the configured domain when AppDomainSet, else ""
// (unset or the example.com placeholder). Callers must use this —
// not AppDomain — for trust, or the placeholder default would be
// treated as a domain this install owns.
func (c *Config) TrustedAppDomain() string {
	if !c.appDomainSet {
		return ""
	}
	return c.appDomain
}
func (c *Config) APIHost() string { return c.apiHost }

// AdminDomainOnly reports whether the admin panel may only be opened from a
// host under APP_DOMAIN (localhost/IP are blocked).
func (c *Config) AdminDomainOnly() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.adminDomainOnly
}

// BackendURL returns the stored backend URL. It may be empty: the frontend
// then falls back to its own origin, so a separate API host is optional.
func (c *Config) BackendURL() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.backendURL
}

func (c *Config) AuthURL() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.authURL
}

// TrustCFConnectingIP reports whether TRUST_CF_CONNECTING_IP was
// enabled at load (see the field comment): only then is the
// CF-Connecting-IP header from a loopback peer trusted as the
// client identity. Default off.
func (c *Config) TrustCFConnectingIP() bool { return c.trustCFConnectingIP }

// MarkJournalPending records that a backup-import journal could
// not be cleared after an in-process rollback, so a prepared
// journal may still roll state back at the next restart. Config
// mutations fail closed (ErrJournalPending) from here until the
// process restarts and startup recovery resolves the journal.
func (c *Config) MarkJournalPending() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.journalPending = true
}

// JournalPending reports the MarkJournalPending state.
func (c *Config) JournalPending() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.journalPending
}

// MarkJournalCleanupPending records a committed journal/marker
// whose cleanup failed. It never blocks mutations (the durable
// committed marker rules out rollback); it only surfaces that a
// secret-bearing journal file may still need manual removal or a
// restart cleanup.
func (c *Config) MarkJournalCleanupPending() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.journalCleanupPending = true
}

// JournalCleanupPending reports the MarkJournalCleanupPending state.
func (c *Config) JournalCleanupPending() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.journalCleanupPending
}

// ClearJournalCleanupPending discharges the cleanup note after a
// later import cleanup succeeds.
func (c *Config) ClearJournalCleanupPending() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.journalCleanupPending = false
}

// FormatBytes exposes the shared human-readable byte formatter.
func (c *Config) FormatBytes(n int64) string { return formatBytes(n) }

// Settings is the mutable subset of Config that the admin settings panel
// controls at runtime. Values are the raw stored ones (BackendURL/AuthURL may
// be empty, meaning "computed default" / "page origin").
type Settings struct {
	RootFolderID           string
	PrimaryDownloadAccount string
	AccountStorageCapBytes int64
	AdminUsername          string
	AdminPasswordHash      string
	AdminDomainOnly        bool
	ClientID               string
	ClientSecret           string
	RedirectURI            string
	BackendURL             string
	AuthURL                string
}

// SettingsSnapshot copies the current mutable settings under the read lock.
func (c *Config) SettingsSnapshot() Settings {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return Settings{
		RootFolderID:           c.rootFolderID,
		PrimaryDownloadAccount: c.primaryDownloadAccount,
		AccountStorageCapBytes: c.accountStorageCapBytes,
		AdminUsername:          c.adminUsername,
		AdminPasswordHash:      c.adminPasswordHash,
		AdminDomainOnly:        c.adminDomainOnly,
		ClientID:               c.clientID,
		ClientSecret:           c.clientSecret,
		RedirectURI:            c.redirectURI,
		BackendURL:             c.backendURL,
		AuthURL:                c.authURL,
	}
}

// SettingsSnapshotWithVersion returns the settings, their version,
// the TOTP enrollment state and the env-locked keys from ONE lock
// acquisition. Reading them through separate getters could mix
// moments (form fields from before a concurrent save, version from
// after it), which either 409s a fresh form or — worse — pairs a
// stale form with a fresh version and lets the CAS pass over an
// intervening change.
func (c *Config) SettingsSnapshotWithVersion() (settings Settings, version string, totpEnabled bool, envLocked []string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.settingsLocked(), c.settingsVersionLocked(), c.totpSecret != "", c.envLockedKeysLocked()
}

// SettingsSnapshotFull is every GET-settings input from ONE lock
// acquisition: fields, version, TOTP state, env locks, warnings,
// must-change and journal states. Reading warnings/journal through
// separate getters could pair a new warning set with a stale
// must-change verdict (or vice versa) across a concurrent reload.
type SettingsSnapshotFull struct {
	Settings              Settings
	Version               string
	TOTPEnabled           bool
	EnvLocked             []string
	Warnings              []string
	MustChangePassword    bool
	JournalPending        bool
	JournalCleanupPending bool
}

func (c *Config) SettingsSnapshotFull() SettingsSnapshotFull {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return SettingsSnapshotFull{
		Settings:              c.settingsLocked(),
		Version:               c.settingsVersionLocked(),
		TOTPEnabled:           c.totpSecret != "",
		EnvLocked:             c.envLockedKeysLocked(),
		Warnings:              c.warningsLocked(),
		MustChangePassword:    c.mustChangePassword || c.mustChangePasswordOverride,
		JournalPending:        c.journalPending,
		JournalCleanupPending: c.journalCleanupPending,
	}
}

// AuthSnapshot is the atomic credential state a login is verified
// against and signed with: username, password hash, TOTP secret,
// signing key, session version and the domain-only gate, all from
// one lock acquisition. Signing with the snapshot's session version
// (not a later SessionVersion() read) means a credential change that
// lands mid-login revokes the just-issued token instead of the login
// minting a fresh session under the new version with old proofs.
type AuthSnapshot struct {
	AdminUsername     string
	AdminPasswordHash string
	TOTPSecret        string
	// TOTPSecretHash binds a verified TOTP counter to the exact
	// secret it was verified against (ConsumeTOTPCounter): if the
	// secret rotates between verification and consumption, the
	// counter must not land on the new secret's replay ledger.
	TOTPSecretHash     string
	SecretKey          string
	SessionVersion     int64
	AdminDomainOnly    bool
	MustChangePassword bool
}

// TOTPSecretHash hashes a TOTP secret for counter-consumption
// binding. The hash, never the secret, travels through callers.
func TOTPSecretHash(secret string) string {
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// AuthSnapshot captures the current AuthSnapshot under one read lock.
func (c *Config) AuthSnapshot() AuthSnapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return AuthSnapshot{
		AdminUsername:      c.adminUsername,
		AdminPasswordHash:  c.adminPasswordHash,
		TOTPSecret:         c.totpSecret,
		TOTPSecretHash:     TOTPSecretHash(c.totpSecret),
		SecretKey:          c.secretKey,
		SessionVersion:     c.sessionVersion,
		AdminDomainOnly:    c.adminDomainOnly,
		MustChangePassword: c.mustChangePassword || c.mustChangePasswordOverride,
	}
}

// SettingsVersion is an opaque version/etag for the settings form:
// it changes whenever any settings field, the TOTP enrollment state,
// or the session version changes. GET /api/admin/settings returns it;
// the save must send it back, so a form loaded before a concurrent
// change is rejected with 409 instead of silently overwriting it.
func (c *Config) SettingsVersion() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.settingsVersionLocked()
}

// settingsVersionLocked hashes the effective settings. Secret values
// feed the hash but are never exposed by it. Must hold c.mu.
func (c *Config) settingsVersionLocked() string {
	s := c.settingsLocked()
	h := sha256.New()
	fmt.Fprintf(h, "%q\x00%q\x00%d\x00%q\x00%q\x00%t\x00%q\x00%q\x00%q\x00%q\x00%q\x00%t\x00%d",
		s.RootFolderID, s.PrimaryDownloadAccount, s.AccountStorageCapBytes,
		s.AdminUsername, s.AdminPasswordHash, s.AdminDomainOnly,
		s.ClientID, s.ClientSecret, s.RedirectURI, s.BackendURL, s.AuthURL,
		c.totpSecret != "", c.sessionVersion)
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// ErrSettingsConflict reports a lost-update race: the settings changed
// between the caller's snapshot and its apply, so applying would
// silently overwrite the intervening change (e.g. a password change).
var ErrSettingsConflict = errors.New("settings changed concurrently; reload and retry")

// ErrTOTPReplay reports a step-up TOTP counter that was already
// consumed, detected inside the settings CAS so the code is only ever
// consumed when the apply actually proceeds.
var ErrTOTPReplay = errors.New("two-factor code already used")

// ErrTOTPAlreadyEnabled / ErrTOTPNotEnabled report atomic TOTP
// check-and-set races.
var (
	ErrTOTPAlreadyEnabled = errors.New("two-factor authentication is already enabled")
	ErrTOTPNotEnabled     = errors.New("two-factor authentication is not enabled")
)

func (c *Config) settingsLocked() Settings {
	return Settings{
		RootFolderID:           c.rootFolderID,
		PrimaryDownloadAccount: c.primaryDownloadAccount,
		AccountStorageCapBytes: c.accountStorageCapBytes,
		AdminUsername:          c.adminUsername,
		AdminPasswordHash:      c.adminPasswordHash,
		AdminDomainOnly:        c.adminDomainOnly,
		ClientID:               c.clientID,
		ClientSecret:           c.clientSecret,
		RedirectURI:            c.redirectURI,
		BackendURL:             c.backendURL,
		AuthURL:                c.authURL,
	}
}

func (c *Config) setSettingsLocked(s Settings) {
	c.rootFolderID = s.RootFolderID
	c.primaryDownloadAccount = s.PrimaryDownloadAccount
	c.accountStorageCapBytes = s.AccountStorageCapBytes
	c.adminUsername = s.AdminUsername
	c.adminPasswordHash = s.AdminPasswordHash
	c.adminDomainOnly = s.AdminDomainOnly
	c.clientID = s.ClientID
	c.clientSecret = s.ClientSecret
	c.redirectURI = s.RedirectURI
	c.backendURL = s.BackendURL
	c.authURL = s.AuthURL
	// Environment overrides stay effective live; panel edits to them
	// neither take effect nor persist until the variable is unset.
	// The load-captured parsed values are re-applied, never a fresh
	// os.Getenv: ADMIN_DOMAIN_ONLY=enabled and a whitespace-padded
	// ACCOUNT_STORAGE_CAP_BYTES parse at load (parseBoolStrict /
	// trimmed ParseInt) and must keep that exact meaning here.
	if c.envAdminDomainOnly {
		c.adminDomainOnly = c.envAdminDomainOnlyValue
	}
	if c.envBackendURL {
		c.backendURL = c.envBackendURLValue
	}
	if c.envAuthURL {
		c.authURL = c.envAuthURLValue
	}
	if c.envCap {
		c.accountStorageCapBytes = c.envCapValue
	}
}

// ApplySettings swaps in new values and persists them to oauth_config.json.
// The values are live immediately (no restart); if the file write fails the
// in-memory state is reverted so the file stays authoritative.
func (c *Config) ApplySettings(s Settings) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.applySettingsLocked(nil, s, false, "", 0, false, "", false)
	return err
}

// ApplySettingsCAS is ApplySettings guarded against lost updates: it
// applies only if the current settings still equal prev (the snapshot
// the caller based its edit on), else ErrSettingsConflict. With
// bumpSessionVersion the session version is incremented in the same
// single persist, so a credential change and the revocation of other
// sessions are atomic — no window where the new password is live but
// old sessions still work. Returns the resulting session version.
func (c *Config) ApplySettingsCAS(prev, next Settings, bumpSessionVersion bool) (int64, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.applySettingsLocked(&prev, next, bumpSessionVersion, "", 0, false, "", false)
}

// ApplySettingsCASVersioned is ApplySettingsCAS plus the form-load
// settings version and deferred step-up TOTP consumption: the version
// is re-checked under the write lock (a concurrent change since the
// form was loaded yields ErrSettingsConflict), and the TOTP counter
// is consumed in the same persist only after the CAS passes — a
// conflicted save never burns the admin's one-time code, and a
// replayed code yields ErrTOTPReplay without applying anything.
func (c *Config) ApplySettingsCASVersioned(prev, next Settings, bumpSessionVersion bool, expectedVersion string, totpCounter int64, consumeTOTP bool, totpSecretHash string) (int64, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.applySettingsLocked(&prev, next, bumpSessionVersion, expectedVersion, totpCounter, consumeTOTP, totpSecretHash, false)
}

// ApplySettingsCASVersionedLocked is ApplySettingsCASVersioned for a
// caller already holding LockWrites across the apply and whatever
// must be atomic with it (the settings handler's session-cookie
// reissue: no credential change can interleave between the apply
// and signing the replacement cookie).
func (c *Config) ApplySettingsCASVersionedLocked(prev, next Settings, bumpSessionVersion bool, expectedVersion string, totpCounter int64, consumeTOTP bool, totpSecretHash string) (int64, error) {
	return c.applySettingsLocked(&prev, next, bumpSessionVersion, expectedVersion, totpCounter, consumeTOTP, totpSecretHash, false)
}

// ApplySettingsCASVersionedLockedTrustedPassword is
// ApplySettingsCASVersionedLocked for a caller that already
// verified the PLAINTEXT new password is not the public
// default (the settings handler rejects it before hashing):
// the changed-hash default check is a bcrypt compare against
// a fresh salted hash, which by construction always misses
// the IsDefaultAdminPasswordHash cache and costs a third
// bcrypt operation per password change for a verdict the
// plaintext check already gave. Only pass a hash this process
// just minted from a plaintext-checked password; every other
// caller keeps the checked variant.
func (c *Config) ApplySettingsCASVersionedLockedTrustedPassword(prev, next Settings, bumpSessionVersion bool, expectedVersion string, totpCounter int64, consumeTOTP bool, totpSecretHash string) (int64, error) {
	return c.applySettingsLocked(&prev, next, bumpSessionVersion, expectedVersion, totpCounter, consumeTOTP, totpSecretHash, true)
}

// applyPrecheckLocked is the conflict/replay judgement of
// applySettingsLocked, factored out so it can run under the read
// lock before the default-password bcrypt compare (a conflicted
// or replayed save must not pay ~100ms of bcrypt only to be
// refused) and again under the write lock before applying.
// Caller holds c.mu (either mode) and writeMu.
func (c *Config) applyPrecheckLocked(prev *Settings, expectedVersion string, totpCounter int64, consumeTOTP bool, totpSecretHash string) error {
	cur := c.settingsLocked()
	if prev != nil && *prev != cur {
		return ErrSettingsConflict
	}
	if expectedVersion != "" && expectedVersion != c.settingsVersionLocked() {
		return ErrSettingsConflict
	}
	if consumeTOTP && (c.totpSecret == "" || totpSecretHash == "" ||
		TOTPSecretHash(c.totpSecret) != totpSecretHash || totpCounter <= c.totpLastCounter) {
		// Also covers the secret rotating between step-up
		// verification and this apply: the counter was proven
		// against a different secret and must not be consumed
		// against the new one.
		return ErrTOTPReplay
	}
	return nil
}

// applySettingsLocked assumes writeMu is held.
func (c *Config) applySettingsLocked(prev *Settings, next Settings, bump bool, expectedVersion string, totpCounter int64, consumeTOTP bool, totpSecretHash string, trustedPasswordHash bool) (int64, error) {
	// Conflict/replay precheck first (read lock): writeMu is
	// held, so no other mutator can change the settings, TOTP
	// secret/counter or session version between this check and
	// the apply below, and a refused save skips the bcrypt
	// default-password compare entirely.
	c.mu.RLock()
	precheckErr := c.applyPrecheckLocked(prev, expectedVersion, totpCounter, consumeTOTP, totpSecretHash)
	curHashForDefaultCheck := c.adminPasswordHash
	svAtPrecheck := c.sessionVersion
	c.mu.RUnlock()
	if precheckErr != nil {
		return svAtPrecheck, precheckErr
	}
	// The default-password check is a bcrypt compare; run it
	// before c.mu so a password change does not stall every
	// config reader (auth is per-request) for ~100ms. writeMu
	// is held, so the current hash cannot change between this
	// read and the apply; the changed-hash judgement below
	// reuses this result.
	nextIsDefault := !trustedPasswordHash &&
		next.AdminPasswordHash != curHashForDefaultCheck &&
		IsDefaultAdminPasswordHash(next.AdminPasswordHash)
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.settingsLocked()
	// Re-judged under the write lock: the precheck above is an
	// optimisation, this is the authoritative check.
	if err := c.applyPrecheckLocked(prev, expectedVersion, totpCounter, consumeTOTP, totpSecretHash); err != nil {
		return c.sessionVersion, err
	}
	// Refuse setting the password to the public default. Only a
	// CHANGED hash is judged: a settings save that keeps the
	// current hash (password field left blank) is not setting it,
	// and must not brick unrelated saves while the must-change
	// gate is up — the gate itself stays until a real change.
	if next.AdminPasswordHash != cur.AdminPasswordHash && nextIsDefault {
		return c.sessionVersion, ErrDefaultAdminPassword
	}
	// No-op save: nothing changes, no session bump, no TOTP
	// consumption owed — skip the persist rewrite (5 fsyncs for
	// a save that changes nothing) UNLESS the file still owes a
	// repair a persist would have done: re-sealing a legacy
	// stored secret (e.g. the load-time reseal failed on a
	// read-only directory and this save is the retry), making
	// an in-memory must-change override durable, pruning
	// expired denylist entries, or tightening loose file
	// permissions to 0600. needsRepairLocked decides; a truly
	// clean no-op still skips the rewrite.
	if next == cur && !bump && !consumeTOTP {
		// Still surface journal-pending and external-change
		// refusals a persist would have raised; only the
		// rewrite is skipped.
		if c.journalPending {
			return c.sessionVersion, ErrJournalPending
		}
		data, err := c.externalChangeLocked()
		if err != nil {
			return c.sessionVersion, err
		}
		if c.needsRepairLocked(data) {
			if err := c.persistLocked(); err != nil {
				return c.sessionVersion, err
			}
		} else if err := c.dischargeDurabilityLocked(); err != nil {
			// Defence in depth: needsRepairLocked already
			// routes pending durability/.bak state through
			// persist, but a no-op must never report success
			// over an unconfirmed landed write.
			return c.sessionVersion, err
		}
		return c.sessionVersion, nil
	}
	prevSV, prevSecret, prevCounter := c.sessionVersion, c.secretKey, c.totpLastCounter
	prevMustChange, prevMustChangeOverride := c.mustChangePassword, c.mustChangePasswordOverride
	c.setSettingsLocked(next)
	switch {
	case next.AdminPasswordHash != "" && next.AdminPasswordHash != cur.AdminPasswordHash:
		// Password actually changed to a non-default hash
		// (checked above): the gate clears.
		c.mustChangePassword, c.mustChangePasswordOverride = false, false
	case next.AdminPasswordHash == "" && cur.AdminPasswordHash != "":
		// Hash cleared: the next startup would apply the public
		// default, so gate now instead of leaving a window.
		c.mustChangePassword, c.mustChangePasswordOverride = true, true
	}
	if consumeTOTP {
		c.totpLastCounter = totpCounter
	}
	if bump {
		if err := c.bumpSVLocked(); err != nil {
			c.setSettingsLocked(cur)
			c.sessionVersion, c.secretKey, c.totpLastCounter = prevSV, prevSecret, prevCounter
			c.mustChangePassword, c.mustChangePasswordOverride = prevMustChange, prevMustChangeOverride
			return prevSV, err
		}
	}
	if err := c.persistLocked(); err != nil {
		if IsConfigWriteLanded(err) {
			// The change landed on disk: keep it in memory
			// (rolling back would split memory from disk and
			// a restart would revive the reported-failed
			// change). Only durability confirmation is owed.
			return c.sessionVersion, err
		}
		c.setSettingsLocked(cur)
		// setSettingsLocked re-applies env overrides; cur already held
		// the effective values, so this restores them exactly.
		c.sessionVersion, c.secretKey, c.totpLastCounter = prevSV, prevSecret, prevCounter
		c.mustChangePassword, c.mustChangePasswordOverride = prevMustChange, prevMustChangeOverride
		return prevSV, err
	}
	// Repaired/rotated fields no longer need their load warnings.
	for _, f := range []struct {
		key     string
		changed bool
	}{
		{"root_folder_id", cur.RootFolderID != next.RootFolderID},
		{"primary_download_account", cur.PrimaryDownloadAccount != next.PrimaryDownloadAccount},
		{"account_storage_cap_bytes", cur.AccountStorageCapBytes != next.AccountStorageCapBytes},
		{"admin_username", cur.AdminUsername != next.AdminUsername},
		{"admin_password_hash", cur.AdminPasswordHash != next.AdminPasswordHash},
		{"admin_domain_only", cur.AdminDomainOnly != next.AdminDomainOnly},
		{"client_id", cur.ClientID != next.ClientID},
		{"client_secret", cur.ClientSecret != next.ClientSecret},
		{"redirect_uri", cur.RedirectURI != next.RedirectURI},
		{"backend_url", cur.BackendURL != next.BackendURL},
		{"auth_url", cur.AuthURL != next.AuthURL},
	} {
		if f.changed {
			c.clearWarningsLocked(f.key)
		}
	}
	return c.sessionVersion, nil
}

// bumpSVLocked increments the session version, rotating secret_key
// and restarting at 1 at the MaxSessionVersion bound instead of
// exceeding it (which the loader would then reject). Must hold c.mu;
// the caller persists and rolls back secretKey/sessionVersion on
// failure.
func (c *Config) bumpSVLocked() error {
	if c.sessionVersion >= MaxSessionVersion {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return fmt.Errorf("rotating secret key at the session version bound: %w", err)
		}
		c.secretKey = fmt.Sprintf("%x", b)
		c.sessionVersion = 1
		return nil
	}
	c.sessionVersion++
	return nil
}

// persistLocked writes the current settings into oauth_config.json, keeping
// keys unknown to Go (e.g. public_share) intact, leaving a .bak copy of
// the previous file (atomically, 0600), and swapping atomically via
// rename with fsync. Values sourced from the environment are never
// written back: for env-overridden keys the file's previous value (if
// any) is preserved untouched. Must be called with c.mu held.
//
// Reader stall, by design: callers swap the in-memory state in
// before persisting and roll it back on error, so c.mu must stay
// held across the file IO — releasing it mid-persist would let
// readers observe (and authenticate against) state that is not
// yet durable and may still be rolled back. writeMu already
// serializes mutators, so the stall is bounded by one persist's
// fsyncs and only on an actual change: the canonical no-op skip
// below (with ciphertext reuse) makes unchanged persists a read,
// and the bcrypt checks run before c.mu (applySettingsLocked,
// SetAdminPassword).
func (c *Config) persistLocked() error {
	return c.persistLockedMode(persistBakRequired)
}

// persistLockedBestEffortBak is persistLocked for TOTP state: a .bak
// copy that cannot be written (full disk, a directory in its place)
// must not block persisting the replay counter / enrollment, or a
// consumed code could be replayed after a restart and 2FA changes
// would fail for an unrelated reason. The failure is logged loudly.
func (c *Config) persistLockedBestEffortBak() error {
	return c.persistLockedMode(persistBakBestEffort)
}

// persistLockedNoBak skips the .bak copy entirely: for the TOTP
// replay-counter consume, which runs on every login/step-up and
// whose whole value is the counter itself — the atomic rename +
// fsyncs of the main file are the durability that matters, and
// the .bak write/verify/remove cycle tripled its fsync count.
func (c *Config) persistLockedNoBak() error {
	return c.persistLockedMode(persistBakNone)
}

type persistBakMode int

const (
	persistBakRequired persistBakMode = iota
	persistBakBestEffort
	persistBakNone
)

// dischargeDurabilityLocked confirms a landed-but-unsynced
// rename (durabilityPending) with a directory fsync and then
// removes the .bak a persist wrote (pendingBakRemoval),
// verifying the live file still matches the adopted
// fingerprint first. Every success path that would otherwise
// report success without writing (no-op shortcuts, the
// canonical no-op persist, MarkMustChangePassword's shortcut,
// export/import preflight) runs it first, and persist runs it
// before writing over a landed file: success must never be
// reported for a rename whose crash-durability was never
// confirmed, the secret-bearing .bak must not linger once it
// is, and diverged in-memory state (a caller rollback of the
// landed change) is refused with ErrLandedStateDiverged
// instead of being blessed. A pending import journal owns the
// .bak copies, so discharge refuses then too. Must hold c.mu.
//
// State machine: a failed directory fsync keeps every flag and
// the landed tracking. Once the fsync succeeds the landed
// rename is durable, so durabilityPending and the landed
// tracking clear even if .bak verification/removal then fails
// (pendingBakRemoval alone remains for the next persist to
// retry; a differing persist may supersede the .bak, a no-op
// success may not be reported over it). Verification failure
// keeps pendingBakRemoval and names the actual cause.
func (c *Config) dischargeDurabilityLocked() error {
	if !c.durabilityPending && !c.pendingBakRemoval && c.landedState == nil {
		return nil
	}
	if c.journalPending {
		return ErrJournalPending
	}
	if c.landedDivergedLocked() {
		return ErrLandedStateDiverged
	}
	if err := configSyncDirFn(filepath.Dir(c.path)); err != nil {
		return fmt.Errorf("%w: fsyncing config directory to confirm a previous landed write: %w", ErrConfigDurabilityUnconfirmed, err)
	}
	// The landed rename is crash-durable now.
	c.durabilityPending = false
	c.landedBaseState, c.landedState = nil, nil
	if c.pendingBakRemoval {
		back, rerr := readFileCapped(c.path, maxConfigFileBytes)
		if rerr != nil {
			return fmt.Errorf("reading persisted oauth_config.json before removing oauth_config.json.bak: %w", rerr)
		}
		if !c.fileExists || configFileHash(back) != c.fileHash {
			return fmt.Errorf("oauth_config.json on disk does not match the state this process persisted; refusing to remove oauth_config.json.bak until the external change is resolved by a restart")
		}
		if rerr := os.Remove(c.path + ".bak"); rerr != nil && !os.IsNotExist(rerr) {
			return fmt.Errorf("removing oauth_config.json.bak after confirming durability: %w", rerr)
		}
		if serr := configSyncDirFn(filepath.Dir(c.path)); serr != nil {
			// The .bak is gone but its removal is not yet
			// crash-durable; keep pendingBakRemoval set so
			// the next persist re-syncs (removal then
			// reports NotExist, which is fine).
			return fmt.Errorf("%w: fsyncing config directory after .bak removal: %w", ErrConfigDurabilityUnconfirmed, serr)
		}
		c.pendingBakRemoval = false
	}
	return nil
}

func (c *Config) persistLockedMode(bakMode persistBakMode) error {
	if c.journalPending {
		// A prepared import journal may still be on disk (its
		// Clear failed after a rollback): the next restart
		// rolls config/tokens/service accounts back to the
		// pre-import snapshot, so persisting any mutation now
		// would be silently undone — or worse, a revocation
		// or credential rotation resurrected. Fail closed
		// until restart/recovery. (TOTP counter consumes go
		// through here too: advancing the counter now would
		// likewise be rolled back into a replay window.)
		return ErrJournalPending
	}
	// A previous landed-but-unconfirmed write must discharge
	// before this persist writes anything: writing over it from
	// memory that rolled the landed change back would silently
	// revert it, and writing a newer state while the directory
	// fsync still fails would overwrite the .bak recovery copy
	// with the landed state and stack a second unconfirmed
	// rename on the first. Discharge refuses diverged memory
	// (ErrLandedStateDiverged) and a still-failing fsync
	// (ErrConfigDurabilityUnconfirmed, durabilityPending still
	// set); a .bak-only cleanup failure after durability was
	// confirmed does not block this write, which supersedes or
	// retries the .bak below. baseForLanded is captured first:
	// if this write itself lands unsynced, its delta is judged
	// against the state it superseded.
	baseForLanded := c.lastDurableState
	if c.landedState != nil {
		baseForLanded = c.landedState
	}
	if c.durabilityPending || c.landedState != nil {
		if err := c.dischargeDurabilityLocked(); err != nil && c.durabilityPending {
			return err
		}
	}
	bakWritten := false
	// External-change detection: if the file on disk is not the one
	// this process last loaded/persisted, someone changed it behind
	// our back (manual edit, another tool — set-password is already
	// excluded by the advisory instance lock while the server runs).
	// Overwriting it from in-memory state would silently discard
	// that change (and could resurrect revoked sessions or a cleared
	// TOTP secret), so a semantic change is refused and the operator
	// restarts, which loads the on-disk state deliberately. A
	// formatting-only rewrite is recognised and accepted instead
	// (externalChangeLocked), so cosmetic touches never brick the
	// TOTP counter persist. Backup import/reload refresh the
	// fingerprint through loadConfigFile, so they never trip this.
	data, err := c.externalChangeLocked()
	if err != nil {
		return err
	}
	parsed := map[string]interface{}{}
	if data != nil {
		// Skip the raw-key scan only for the exact bytes
		// already proven clean (see fileRawKeysClean); a
		// hand-edited file with duplicate/repaired keys has
		// a different fingerprint and is always scanned.
		if !(c.fileRawKeysClean && c.fileExists &&
			configFileHash(data) == c.fileHash) {
			if kerr := checkConfigRawKeys(data); kerr != nil {
				return kerr
			}
			c.fileRawKeysClean = true
			c.fileHash, c.fileExists = configFileHash(data), true
		}
		var perr error
		parsed, perr = decodeRawObject(data)
		if perr != nil {
			return fmt.Errorf("reading the existing oauth_config.json: %w", perr)
		}
	}
	// data == nil: fresh file; secret_key/token key are written
	// by the builder below.
	raw, err := c.buildPersistRawLocked(parsed)
	if err != nil {
		return err
	}

	// No-op persist: the rebuilt file is canonically identical
	// to what is on disk (unchanged bound secrets reuse their
	// stored ciphertext above, so this actually fires; legacy
	// plaintext/v1/unbound forms were re-sealed above and make
	// the canonical form differ, so they never skip). Skip the
	// .bak cycle and the rewrite — repeated TOTP consumes /
	// no-op saves / double-persist callers cost one read instead
	// of five fsyncs. The journal-pending gate above still ran,
	// the denylist prune above already applied in memory, and a
	// must-change override whose flag is already in the file
	// becomes the persisted flag here. Loose file permissions
	// are the one repair a canonical match does not imply:
	// tighten them (chmod + directory fsync) instead of
	// rewriting, and surface a failure rather than reporting a
	// repair that did not happen.
	rawCanonical := canonicalJSONValue(raw)
	if data != nil && c.fileCanonical != "" &&
		rawCanonical == c.fileCanonical {
		if c.configPermsLooseLocked() {
			if err := os.Chmod(c.path, 0o600); err != nil {
				return fmt.Errorf("tightening oauth_config.json permissions to 0600: %w", err)
			}
			if err := configSyncDirFn(filepath.Dir(c.path)); err != nil {
				return fmt.Errorf("fsyncing config directory after tightening oauth_config.json permissions: %w", err)
			}
		}
		// A previous rename may have landed without its
		// directory fsync (durabilityPending): this no-op
		// writes nothing, so it must confirm that rename —
		// and clear the .bak it left — before reporting
		// success, or the retry of the very mutation that
		// landed would succeed on a write a crash can undo.
		if err := c.dischargeDurabilityLocked(); err != nil {
			return err
		}
		if c.mustChangePasswordOverride {
			c.mustChangePassword = true
		}
		// The file already holds the bound secrets / flag the
		// load-time reseal warning said could not be persisted.
		c.clearWarningsLocked("config_secrets_reseal")
		c.lastDurableState = c.snapshotLocked()
		return nil
	}
	// Marshal before writing the .bak, so no failure path sits
	// between the .bak landing and the main write that could
	// strand the copy without pendingBakRemoval set.
	out, err := marshalIndentCapped(raw, maxConfigFileBytes)
	if err != nil {
		return err
	}
	out = append(out, '\n')
	// Backup of the pre-change file, written only once the new
	// content is known to differ. Settings writes require it
	// (failure is reported rather than silently proceeding
	// without a recovery copy); TOTP persists treat it as
	// best-effort or skip it (see persistLockedBestEffortBak /
	// persistLockedNoBak).
	if data != nil && bakMode != persistBakNone {
		if berr := writeFileAtomicSync(c.path+".bak", data); berr != nil {
			if errors.Is(berr, errRenameLandedSyncFailed) {
				// The .bak rename landed; only its directory
				// fsync failed. The secret-bearing copy is
				// on disk either way, so it is owed a verified
				// removal once durability confirms — in
				// required mode this persist stops here (the
				// main file is untouched and the caller rolls
				// back; this is NOT ErrConfigWriteLanded,
				// which is reserved for the main rename), in
				// best-effort mode the main write proceeds
				// and its post-write discharge clears it.
				bakWritten = true
				c.pendingBakRemoval = true
				c.durabilityPending = true
			}
			if bakMode == persistBakRequired {
				return fmt.Errorf("writing oauth_config.json.bak: %w", berr)
			}
			log.Printf("WARNING: could not write oauth_config.json.bak (%s); continuing so TOTP state still persists", errForLog(berr))
		} else {
			bakWritten = true
		}
	}
	if err := writeFileAtomicSync(c.path, out); err != nil {
		if bakWritten {
			// Whatever happens to the main write, the .bak
			// copy this persist wrote is owed a verified
			// removal; flag it on every failure path, not
			// only the landed one, or a non-landed main
			// rename failure strands it until an unrelated
			// persist happens to overwrite it.
			c.pendingBakRemoval = true
		}
		if errors.Is(err, errRenameLandedSyncFailed) {
			// The rename landed: adopt the fingerprint (and
			// the must-change promotion / warning discharge
			// below) before reporting the durability
			// failure, or the next persist sees its own
			// landed write as an external change and refuses
			// every write from then on. The in-memory state
			// is kept and tracked as landed (mutators do not
			// roll back on ErrConfigWriteLanded): memory and
			// disk agree, only crash-durability is owed, and
			// no later write may silently revert this one.
			c.fileHash, c.fileExists = configFileHash(out), true
			c.fileCanonical = rawCanonical
			c.fileRawKeysClean = true
			if c.mustChangePasswordOverride {
				c.mustChangePassword = true
			}
			c.noteLandedLocked(baseForLanded)
			c.clearWarningsLocked("config_secrets_reseal")
			return fmt.Errorf("%w: %w", ErrConfigWriteLanded, err)
		}
		return err
	}
	c.fileHash, c.fileExists = configFileHash(out), true
	c.fileCanonical = rawCanonical
	c.fileRawKeysClean = true
	// This write's directory fsync succeeded, which also
	// confirms any earlier landed-but-unsynced rename in the
	// same directory.
	c.durabilityPending = false
	if c.mustChangePasswordOverride {
		c.mustChangePassword = true
	}
	c.landedBaseState, c.landedState = nil, nil
	c.lastDurableState = c.snapshotLocked()
	// This persist landed the bound secrets / must-change flag
	// a failed load-time reseal warned about; the warning's
	// "retries on the next write" is now discharged.
	c.clearWarningsLocked("config_secrets_reseal")
	// .bak retention: the copy holds every secret the config
	// holds, so it must not linger indefinitely. Once the new
	// file is written and read back byte-identical, remove the
	// .bak this persist wrote (never a pre-existing file this
	// persist did not write — e.g. the directory blocking the
	// best-effort TOTP .bak). A failed verify/removal keeps the
	// .bak and logs; the persist itself already succeeded.
	if bakWritten {
		// This persist's .bak supersedes any pending one.
		c.pendingBakRemoval = true
		if err := c.dischargeDurabilityLocked(); err != nil {
			log.Printf("WARNING: %s; keeping oauth_config.json.bak for the next persist to clear", errForLog(err))
		}
	} else if c.pendingBakRemoval {
		// An earlier landed persist's .bak (this persist
		// wrote none, e.g. the TOTP no-bak path): clear it
		// now that durability is confirmed above.
		if err := c.dischargeDurabilityLocked(); err != nil {
			log.Printf("WARNING: %s; keeping oauth_config.json.bak for the next persist to clear", errForLog(err))
		}
	}
	return nil
}

// buildPersistRawLocked builds the raw config map a persist
// would write from the parsed on-disk map: unknown keys are
// preserved, env-overridden keys keep the file's value, known
// fields are normalized to the in-memory values (legacy secret
// forms re-sealed bound, must-change override made durable,
// expired denylist entries pruned in memory and file). Shared
// by persistLockedMode and needsRepairLocked so the no-op
// repair judgement can never drift narrower than the persist
// normalization it stands in for. The input map is not mutated
// (shallow copy; nested unknown values are shared read-only).
// Must hold c.mu.
func (c *Config) buildPersistRawLocked(parsed map[string]interface{}) (map[string]interface{}, error) {
	raw := make(map[string]interface{}, len(parsed))
	for k, v := range parsed {
		raw[k] = v
	}
	// One AEAD for both config secrets (key derivation + AES key
	// schedule), shared by the reuse checks and any re-seal.
	var aead cipher.AEAD
	if c.clientSecret != "" || c.totpSecret != "" {
		var aerr error
		aead, aerr = c.secretAEADLocked()
		if aerr != nil {
			return nil, fmt.Errorf("encrypting config secrets: %w", aerr)
		}
	}
	encSecret, err := c.encryptedSecretReuseLocked(aead, c.clientSecret, ConfigClientSecretBinding, raw["client_secret"])
	if err != nil {
		return nil, fmt.Errorf("encrypting client_secret: %w", err)
	}
	raw["secret_key"] = c.secretKey
	if c.envTokenKey {
		// Never persist the env secret; keep whatever the file held.
	} else if c.tokenKey != "" {
		raw["token_encryption_key"] = c.tokenKey
	}
	raw["root_folder_id"] = c.rootFolderID
	raw["primary_download_account"] = c.primaryDownloadAccount
	if !c.envCap {
		raw["account_storage_cap_bytes"] = c.accountStorageCapBytes
	}
	raw["admin_username"] = c.adminUsername
	raw["admin_password_hash"] = c.adminPasswordHash
	if c.mustChangePassword || c.mustChangePasswordOverride {
		// An in-memory-only gate becomes durable on the first
		// successful persist, whatever triggered it.
		raw["must_change_password"] = true
	} else {
		delete(raw, "must_change_password")
	}
	if !c.envAdminDomainOnly {
		raw["admin_domain_only"] = c.adminDomainOnly
	}
	raw["client_id"] = c.clientID
	if c.clientSecretUndecryptable && c.clientSecret == "" {
		// Recovery: preserve the undecryptable ciphertext verbatim
		// instead of destroying it with an empty value.
	} else {
		raw["client_secret"] = encSecret
	}
	raw["redirect_uri"] = c.redirectURI
	if !c.envBackendURL {
		raw["backend_url"] = c.backendURL
	}
	if !c.envAuthURL {
		raw["auth_url"] = c.authURL
	}
	raw["session_version"] = c.sessionVersion
	encTOTP, err := c.encryptedSecretReuseLocked(aead, c.totpSecret, ConfigTOTPSecretBinding, raw["totp_secret"])
	if err != nil {
		return nil, fmt.Errorf("encrypting totp_secret: %w", err)
	}
	if c.totpSecretUndecryptable && c.totpSecret == "" {
		// Recovery without --clear-totp: preserve the ciphertext.
	} else if encTOTP != "" {
		raw["totp_secret"] = encTOTP
		raw["totp_last_counter"] = c.totpLastCounter
	} else {
		delete(raw, "totp_secret")
		delete(raw, "totp_last_counter")
	}
	// Logout denylist, pruned of expired entries.
	now := time.Now().Unix()
	for jti, exp := range c.revokedJTIs {
		if exp <= now {
			delete(c.revokedJTIs, jti)
		}
	}
	if len(c.revokedJTIs) > 0 {
		raw["revoked_jtis"] = c.revokedJTIs
	} else {
		delete(raw, "revoked_jtis")
	}
	return raw, nil
}

// secretAEADLocked builds the AEAD for the config secrets from
// the current encryption key. Must be called with c.mu held
// (the key fields are mu-guarded).
func (c *Config) secretAEADLocked() (cipher.AEAD, error) {
	return crypto.NewSecretAEAD(c.secretKeyForEncryption())
}

// encryptedSecretLocked seals a secret for storage, bound to its
// config field (ConfigClientSecretBinding /
// ConfigTOTPSecretBinding) so the ciphertext cannot be
// transplanted into the other field. The in-memory value is
// always plaintext, so it is always encrypted — even when the
// plaintext itself happens to start with the enc:v1: prefix,
// which must not be mistaken for already-sealed ciphertext.
// Every persist therefore also migrates a legacy plaintext /
// v1 / v2-unbound stored value to bound v2. aead must be the
// secretAEADLocked result (non-nil when plain is non-empty).
// Must be called with c.mu held.
func (c *Config) encryptedSecretLocked(aead cipher.AEAD, plain, binding string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if aead == nil {
		return "", errors.New("encryption key is not configured")
	}
	return crypto.EncryptSecretBound(aead, plain, binding)
}

// encryptedSecretReuseLocked is encryptedSecretLocked with
// ciphertext reuse: the stored value is kept verbatim only when
// it is already in current bound-v2 form for this field
// (!crypto.SecretNeedsReseal) AND opens to exactly the
// in-memory plaintext. That makes an unchanged persist
// canonically identical to the file (the no-op skip in
// persistLockedMode) and stops ciphertext churn on every TOTP
// consume. The SecretNeedsReseal gate is load-bearing, not
// redundant with the decrypt check: DecryptSecretAAD returns
// legacy plaintext as-is and opens v1 (no AAD) under any
// binding, so a decrypt-and-compare reuse would preserve
// plaintext/v1 stored secrets forever — and the canonical
// no-op skip would then never rewrite them. Plaintext, v1,
// v2-unbound, transplanted and non-string stored values are
// therefore always re-sealed bound. Must be called with c.mu
// held; aead as in encryptedSecretLocked.
func (c *Config) encryptedSecretReuseLocked(aead cipher.AEAD, plain, binding string, storedRaw interface{}) (string, error) {
	if plain == "" {
		return "", nil
	}
	// One strict bound decrypt decides reuse: a value in
	// current bound-v2 form opens under exactly this binding
	// (SecretNeedsReseal + a second decrypt opened it twice
	// per secret per persist). Plaintext/v1/v2-unbound/
	// transplanted values fail the prefix or the open and are
	// re-sealed below, exactly as the two-check form judged.
	if stored, ok := storedRaw.(string); ok && aead != nil &&
		strings.HasPrefix(stored, crypto.EncPrefixV2) {
		if dec, derr := crypto.DecryptSecretAAD(aead, stored, binding); derr == nil && dec == plain {
			return stored, nil
		}
	}
	return c.encryptedSecretLocked(aead, plain, binding)
}

// configPermsLooseLocked reports whether the config file is
// group/world-accessible. Windows permission bits do not model
// this (Go reports 0666 for a normal file and chmod only
// toggles read-only), so it never reports loose there — the
// same reason syncDir is a no-op on Windows. Must hold c.mu.
func (c *Config) configPermsLooseLocked() bool {
	if runtime.GOOS == "windows" {
		return false
	}
	info, err := os.Stat(c.path)
	return err == nil && info.Mode().Perm()&0o077 != 0
}

// needsRepairLocked reports whether a no-op save (settings or
// OAuth credentials unchanged) still owes the file a repair
// only a persist performs, so the caller runs persistLocked
// instead of skipping it:
//
//   - durability state is pending (a landed-but-unconfirmed
//     write, its secret-bearing .bak, or landed tracking): the
//     persist discharges before any success is reported, and
//     refuses diverged memory;
//   - the must-change gate is not durable as the in-memory
//     state says it should be (in-memory override not yet the
//     persisted flag);
//   - the logout denylist holds expired entries in memory
//     (time passed since load);
//   - the config file permissions are looser than 0600;
//   - any key PRESENT in the file differs from what a persist
//     would write for it — judged by building the persist raw
//     map with the very builder persist uses
//     (buildPersistRawLocked) and comparing per present key,
//     so legacy secret forms awaiting reseal, padded/cleared
//     identifiers and URLs, string/number/boolean legacy
//     spellings of counters, cap, keys and flags, a file-only
//     expired/malformed denylist, and a stale totp counter
//     without a secret are all repairs, exactly as wide as
//     persist normalization. Keys absent from the file are
//     not repairs: defaults apply and merely materializing
//     them would rewrite every minimal config on a no-op save.
//
// data is the current file bytes from externalChangeLocked (nil
// when absent: creating the file is itself the repair). Cheap
// in-memory checks run before the file is parsed, so a clean
// no-op costs one read (already owed for the external-change
// check) plus one parse, the builder's two AES opens and a
// per-key canonical compare — never a rewrite. Must hold c.mu.
func (c *Config) needsRepairLocked(data []byte) bool {
	if data == nil {
		return true
	}
	if c.durabilityPending || c.pendingBakRemoval || c.landedState != nil {
		return true
	}
	if c.mustChangePasswordOverride && !c.mustChangePassword {
		return true
	}
	now := time.Now().Unix()
	for _, exp := range c.revokedJTIs {
		if exp <= now {
			return true
		}
	}
	if c.configPermsLooseLocked() {
		return true
	}
	raw, err := decodeRawObject(data)
	if err != nil {
		// Unreachable for a file externalChangeLocked accepted;
		// let the persist surface the real error.
		return true
	}
	// Security state present in memory but absent from the file
	// is a repair even though absent default keys are not: a
	// restart would lose the gate, the session version, the
	// denylist or the secret itself.
	if _, ok := raw["must_change_password"]; !ok && c.mustChangePassword {
		return true
	}
	if _, ok := raw["session_version"]; !ok && c.sessionVersion != 0 {
		return true
	}
	if _, ok := raw["revoked_jtis"]; !ok && len(c.revokedJTIs) > 0 {
		return true
	}
	for key, value := range map[string]string{
		"secret_key":          c.secretKey,
		"admin_password_hash": c.adminPasswordHash,
		"client_secret":       c.clientSecret,
		"totp_secret":         c.totpSecret,
	} {
		if _, ok := raw[key]; !ok && value != "" {
			return true
		}
	}
	if _, ok := raw["token_encryption_key"]; !ok && !c.envTokenKey && c.tokenKey != "" {
		return true
	}
	built, err := c.buildPersistRawLocked(raw)
	if err != nil {
		// A key/encryption error is the persist's to surface,
		// not a reason to call the file clean.
		return true
	}
	for key, fileVal := range raw {
		builtVal, present := built[key]
		if !present {
			// A persist deletes this key. Only a meaningful
			// stored value is a repair (a stale TOTP secret/
			// counter or denylist a persist would clear);
			// must_change_password:false and empty values
			// are already the clean state in another spelling.
			switch key {
			case "must_change_password":
				if fileVal == true {
					return true
				}
			case "totp_secret":
				if s, ok := fileVal.(string); !ok || s != "" {
					return true
				}
			case "totp_last_counter":
				if canonicalJSONValue(fileVal) != canonicalJSONValue(int64(0)) {
					return true
				}
			case "revoked_jtis":
				if obj, ok := fileVal.(map[string]interface{}); !ok || len(obj) > 0 {
					return true
				}
			}
			continue
		}
		if canonicalJSONValue(fileVal) != canonicalJSONValue(builtVal) {
			return true
		}
	}
	return false
}

// ApplyOAuthCredentials updates only the Google OAuth client settings and
// persists them. The setup wizard uses it so saving credentials cannot disturb
// any other setting. An empty clientSecret keeps the stored secret.
func (c *Config) ApplyOAuthCredentials(clientID, clientSecret, redirectURI string) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.ApplyOAuthCredentialsLocked(clientID, clientSecret, redirectURI)
}

// ApplyOAuthCredentialsLocked is ApplyOAuthCredentials for a caller
// already holding LockWrites (the credentials handler holds it across
// step-up verification and the apply, so the proof and the state it
// authorizes cannot be separated by a concurrent credential change).
func (c *Config) ApplyOAuthCredentialsLocked(clientID, clientSecret, redirectURI string) error {
	return c.ApplyOAuthCredentialsWithTOTPLocked(clientID, clientSecret, redirectURI, 0, false, "")
}

// ApplyOAuthCredentialsWithTOTPLocked is
// ApplyOAuthCredentialsLocked plus deferred step-up TOTP
// consumption in the SAME persist: the handler's confirm used
// to consume the counter (one full config rewrite) and the
// apply then persisted again. The counter is validated
// against the live secret and only lands if the apply
// persists; a replay refuses before anything changes.
func (c *Config) ApplyOAuthCredentialsWithTOTPLocked(clientID, clientSecret, redirectURI string, totpCounter int64, consumeTOTP bool, totpSecretHash string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.validateTOTPConsumeLocked(totpCounter, consumeTOTP, totpSecretHash); err != nil {
		return err
	}
	prevCounter := c.totpLastCounter
	if consumeTOTP {
		c.totpLastCounter = totpCounter
	}
	rollbackCounter := func() { c.totpLastCounter = prevCounter }

	prev := Settings{
		ClientID:     c.clientID,
		ClientSecret: c.clientSecret,
		RedirectURI:  c.redirectURI,
	}
	if clientSecret == "" {
		clientSecret = c.clientSecret
	}
	if clientID == c.clientID && clientSecret == c.clientSecret &&
		redirectURI == c.redirectURI && !consumeTOTP {
		// No-op save: skip the persist rewrite, unless the
		// file still owes a repair (legacy secret reseal,
		// must-change durability, denylist prune, 0600
		// tightening) — see needsRepairLocked.
		if c.journalPending {
			return ErrJournalPending
		}
		data, err := c.externalChangeLocked()
		if err != nil {
			return err
		}
		if c.needsRepairLocked(data) {
			return c.persistLocked()
		}
		// Defence in depth (needsRepairLocked already routes
		// pending durability through persist): a no-op must
		// never report success over an unconfirmed landed
		// write or diverged memory.
		return c.dischargeDurabilityLocked()
	}
	c.clientID = clientID
	c.clientSecret = clientSecret
	c.redirectURI = redirectURI

	if err := c.persistLocked(); err != nil {
		if IsConfigWriteLanded(err) {
			// Landed on disk: keep in memory, counter
			// included; only durability is owed.
			return err
		}
		c.clientID = prev.ClientID
		c.clientSecret = prev.ClientSecret
		c.redirectURI = prev.RedirectURI
		rollbackCounter()
		return err
	}
	return nil
}

// SessionVersion is the current session generation. Admin JWTs carry it as
// the sv claim; bumping it revokes every outstanding session at once.
func (c *Config) SessionVersion() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sessionVersion
}

// BumpSessionVersion increments and persists the session version, revoking
// all admin sessions (cookie and Bearer). Reverts on write failure,
// except a landed write (ErrConfigWriteLanded), which stays live.
func (c *Config) BumpSessionVersion() (int64, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.bumpSessionVersionLocked()
}

// BumpSessionVersionLocked is BumpSessionVersion for a caller
// already holding LockWrites (revoke-sessions verifies step-up
// inside the same lock).
func (c *Config) BumpSessionVersionLocked() (int64, error) {
	return c.bumpSessionVersionLocked()
}

// bumpSessionVersionLocked assumes writeMu is held.
func (c *Config) bumpSessionVersionLocked() (int64, error) {
	return c.BumpSessionVersionWithTOTPLocked(0, false, "")
}

// BumpSessionVersionWithTOTPLocked is BumpSessionVersionLocked
// plus deferred step-up TOTP consumption in the SAME persist
// (revoke-sessions used to pay two full config rewrites: one
// consuming the counter, one bumping the version).
func (c *Config) BumpSessionVersionWithTOTPLocked(totpCounter int64, consumeTOTP bool, totpSecretHash string) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.validateTOTPConsumeLocked(totpCounter, consumeTOTP, totpSecretHash); err != nil {
		return c.sessionVersion, err
	}
	prevSV, prevSecret, prevCounter := c.sessionVersion, c.secretKey, c.totpLastCounter
	if consumeTOTP {
		c.totpLastCounter = totpCounter
	}
	if err := c.bumpSVLocked(); err != nil {
		c.totpLastCounter = prevCounter
		return 0, err
	}
	if err := c.persistLocked(); err != nil {
		if IsConfigWriteLanded(err) {
			return c.sessionVersion, err
		}
		c.sessionVersion, c.secretKey, c.totpLastCounter = prevSV, prevSecret, prevCounter
		return 0, err
	}
	return c.sessionVersion, nil
}

// validateTOTPConsumeLocked judges a deferred TOTP consumption
// against the live secret without persisting: the combined
// mutators above fold the counter into their own single
// persist. Caller holds c.mu and writeMu.
func (c *Config) validateTOTPConsumeLocked(counter int64, consume bool, expectedSecretHash string) error {
	if !consume {
		return nil
	}
	if c.journalPending {
		return ErrJournalPending
	}
	if c.totpSecret == "" || expectedSecretHash == "" ||
		TOTPSecretHash(c.totpSecret) != expectedSecretHash ||
		counter <= c.totpLastCounter {
		return ErrTOTPReplay
	}
	return nil
}

// IsTokenRevoked reports whether a session token's jti is on the
// logout denylist (and not yet expired).
func (c *Config) IsTokenRevoked(jti string) bool {
	if jti == "" {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := time.Now().Unix()
	if exp, ok := c.memoryRevokedJTIs[jti]; ok && exp > now {
		return true
	}
	exp, ok := c.revokedJTIs[jti]
	return ok && exp > now
}

// RevokeJTI adds one session token to the persisted logout denylist,
// so logout revokes that token (cookie or Bearer copy) without
// disturbing other sessions. The entry expires with the token. If
// the denylist is full, every session is revoked instead (version
// bump) rather than evicting a live entry.
func (c *Config) RevokeJTI(jti string, exp int64) error {
	return c.RevokeJTIs(map[string]int64{jti: exp})
}

// RevokeJTIs is RevokeJTI for several tokens at once (logout
// presents Bearer + both cookie variants): one persist for the
// batch instead of one full config rewrite per token.
func (c *Config) RevokeJTIs(entries map[string]int64) error {
	now0 := time.Now().Unix()
	live := map[string]int64{}
	for jti, exp := range entries {
		if jti != "" && exp > now0 {
			live[jti] = exp
		}
	}
	if len(live) == 0 {
		return nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().Unix()
	if c.memoryRevokedJTIs == nil {
		c.memoryRevokedJTIs = map[string]int64{}
	}
	for k, e := range c.memoryRevokedJTIs {
		if e <= now {
			delete(c.memoryRevokedJTIs, k)
		}
	}
	// The in-memory overlay is recorded first and unconditionally:
	// logout kills the tokens in this process even when the
	// persisted denylist cannot be written.
	for jti, exp := range live {
		c.memoryRevokedJTIs[jti] = exp
	}
	if c.journalPending {
		// Prepared-journal pending: persisting the denylist would
		// be rolled back at restart, but refusing logout would
		// leave a possibly stolen token usable until then. The
		// memory overlay is the safe exception — it mutates no
		// on-disk state the journal can resurrect, and restart
		// recovery (the required exit from pending) is where the
		// operator re-establishes sessions from the snapshot.
		return nil
	}
	for k, e := range c.revokedJTIs {
		if e <= now {
			delete(c.revokedJTIs, k)
		}
	}
	if len(c.revokedJTIs) >= 4096 {
		prevSV, prevSecret := c.sessionVersion, c.secretKey
		prevDenylist := c.revokedJTIs
		if err := c.bumpSVLocked(); err != nil {
			return err
		}
		c.revokedJTIs = map[string]int64{}
		if err := c.persistLocked(); err != nil {
			if IsConfigWriteLanded(err) {
				return err
			}
			c.sessionVersion, c.secretKey, c.revokedJTIs = prevSV, prevSecret, prevDenylist
			return err
		}
		return nil
	}
	type prevEntry struct {
		exp int64
		had bool
	}
	prev := map[string]prevEntry{}
	for jti, exp := range live {
		old, had := c.revokedJTIs[jti]
		prev[jti] = prevEntry{old, had}
		c.revokedJTIs[jti] = exp
	}
	if err := c.persistLocked(); err != nil {
		if IsConfigWriteLanded(err) {
			// The revocation landed; keep it (the memory
			// overlay already kills the token in-process).
			return err
		}
		for jti, pe := range prev {
			if pe.had {
				c.revokedJTIs[jti] = pe.exp
			} else {
				delete(c.revokedJTIs, jti)
			}
		}
		return err
	}
	return nil
}

// RehashAdminPassword replaces the stored bcrypt hash with a
// fresh hash of the SAME password (login rehash when the stored
// cost is excessive), only if the stored hash is still oldHash.
// No session bump: the password did not change. Best-effort
// caller semantics: an error leaves the old hash in place.
func (c *Config) RehashAdminPassword(oldHash, newHash string) error {
	if oldHash == "" || newHash == "" || oldHash == newHash {
		return nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.adminPasswordHash != oldHash {
		// Rotated since verification; do not clobber. Still
		// discharge: that rotation may be the landed-but-
		// unconfirmed write, and success must not vouch for it.
		if c.journalPending {
			return ErrJournalPending
		}
		return c.dischargeDurabilityLocked()
	}
	c.adminPasswordHash = newHash
	if err := c.persistLocked(); err != nil {
		if IsConfigWriteLanded(err) {
			return err
		}
		c.adminPasswordHash = oldHash
		return err
	}
	return nil
}

// RaiseTOTPCounterLocked raises the replay counter to at least
// counter (persisting) when the live secret still matches
// secretHash. Backup-import rollback uses it so a step-up code
// consumed for the import cannot be replayed after the rollback
// restores the pre-consume counter snapshot. Caller holds
// LockWrites. A secret mismatch is a no-op (the counter belongs
// to a different enrollment).
func (c *Config) RaiseTOTPCounterLocked(counter int64, secretHash string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.totpSecret == "" || secretHash == "" ||
		TOTPSecretHash(c.totpSecret) != secretHash {
		return nil
	}
	if counter <= c.totpLastCounter {
		// Already covered in memory — but that counter may be
		// a landed-but-unconfirmed write; discharge before
		// reporting it durable (import rollback relies on it).
		if c.journalPending {
			return ErrJournalPending
		}
		return c.dischargeDurabilityLocked()
	}
	prev := c.totpLastCounter
	c.totpLastCounter = counter
	if err := c.persistLockedNoBak(); err != nil {
		if IsConfigWriteLanded(err) {
			return err
		}
		c.totpLastCounter = prev
		return err
	}
	return nil
}

// SetAdminPassword stores a new admin password hash, bumps the
// session version (revoking every session) and optionally clears
// TOTP — one persist, for the set-password recovery CLI. A missing/
// placeholder/short secret_key is minted in the same persist so recovery
// never leaves sessions signable with the known placeholder. A
// missing token key is NOT minted here when it could brick sealed
// tokens; normal startup migration handles that with its
// decrypt-check. Returns the new session version.
func (c *Config) SetAdminPassword(hash string, clearTOTP, clearClientSecret bool) (int64, error) {
	// Refuse the public default on this path too (the
	// set-password CLI hashes then calls here): checked before
	// taking the locks so the bcrypt compare does not block
	// readers. An empty hash is refused as well — it would make
	// the next startup apply the default.
	if hash == "" {
		return 0, errors.New("admin password hash must not be empty")
	}
	if IsDefaultAdminPasswordHash(hash) {
		return 0, ErrDefaultAdminPassword
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	prevHash, prevSV, prevSecret := c.adminPasswordHash, c.sessionVersion, c.secretKey
	prevTOTP, prevCounter := c.totpSecret, c.totpLastCounter
	prevUndecryptable := c.totpSecretUndecryptable
	prevClient, prevClientUndecryptable := c.clientSecret, c.clientSecretUndecryptable
	if len(c.secretKey) < 32 || c.secretKey == "SUPER_SECRET_SECURITY_KEY_CHANGE_ME" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return 0, fmt.Errorf("generating secret key: %w", err)
		}
		c.secretKey = fmt.Sprintf("%x", b)
	}
	c.adminPasswordHash = hash
	prevMustChange, prevMustChangeOverride := c.mustChangePassword, c.mustChangePasswordOverride
	c.mustChangePassword, c.mustChangePasswordOverride = false, false
	if clearTOTP {
		c.totpSecret, c.totpLastCounter, c.totpSecretUndecryptable = "", 0, false
	}
	if clearClientSecret {
		c.clientSecret, c.clientSecretUndecryptable = "", false
	}
	if err := c.bumpSVLocked(); err != nil {
		c.adminPasswordHash, c.sessionVersion, c.secretKey = prevHash, prevSV, prevSecret
		c.mustChangePassword, c.mustChangePasswordOverride = prevMustChange, prevMustChangeOverride
		c.totpSecret, c.totpLastCounter, c.totpSecretUndecryptable = prevTOTP, prevCounter, prevUndecryptable
		c.clientSecret, c.clientSecretUndecryptable = prevClient, prevClientUndecryptable
		return 0, err
	}
	persist := c.persistLocked
	if c.recovery {
		// Recovery must not be blocked by an unwritable .bak.
		persist = c.persistLockedBestEffortBak
	}
	if err := persist(); err != nil {
		if IsConfigWriteLanded(err) {
			// The new password landed; keep it live.
			return c.sessionVersion, err
		}
		c.adminPasswordHash, c.sessionVersion, c.secretKey = prevHash, prevSV, prevSecret
		c.mustChangePassword, c.mustChangePasswordOverride = prevMustChange, prevMustChangeOverride
		c.totpSecret, c.totpLastCounter, c.totpSecretUndecryptable = prevTOTP, prevCounter, prevUndecryptable
		c.clientSecret, c.clientSecretUndecryptable = prevClient, prevClientUndecryptable
		return 0, err
	}
	c.clearWarningsLocked("admin_password_hash", "secret_key")
	if clearTOTP {
		c.clearWarningsLocked("totp_secret", "totp_last_counter")
	}
	if clearClientSecret {
		c.clearWarningsLocked("client_secret")
	}
	return c.sessionVersion, nil
}

// SetSessionVersionLocked sets the session version to an exact value and
// persists it (backup import sets max(current, backup)+1 so neither
// pre-restore nor backup-resurrected sessions survive). The caller must
// hold LockWrites.
func (c *Config) SetSessionVersionLocked(v int64) error {
	if v < 0 || v > MaxSessionVersion {
		return fmt.Errorf("session_version %d is out of range (0-%d)", v, MaxSessionVersion)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	prev := c.sessionVersion
	c.sessionVersion = v
	if err := c.persistLocked(); err != nil {
		if IsConfigWriteLanded(err) {
			return err
		}
		c.sessionVersion = prev
		return err
	}
	return nil
}

// TOTPState returns the decrypted TOTP secret and its replay
// counter from one lock acquisition (backup import compares the
// restored secret/counter against the live ones atomically).
func (c *Config) TOTPState() (secret string, counter int64) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.totpSecret, c.totpLastCounter
}

// TOTPSecret returns the decrypted TOTP secret, or "" when 2FA is disabled.
func (c *Config) TOTPSecret() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.totpSecret
}

// SetTOTPSecret stores (encrypted) or clears ("") the TOTP secret,
// resetting the replay counter.
func (c *Config) SetTOTPSecret(secret string) error {
	return c.SetTOTPSecretWithCounter(secret, 0)
}

// SetTOTPSecretWithCounter stores the TOTP secret with the counter of the
// code that proved enrollment, so that code cannot be replayed at login.
func (c *Config) SetTOTPSecretWithCounter(secret string, counter int64) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	prevSecret, prevCounter := c.totpSecret, c.totpLastCounter
	c.totpSecret = secret
	c.totpLastCounter = counter
	if err := c.persistLockedBestEffortBak(); err != nil {
		if IsConfigWriteLanded(err) {
			return err
		}
		c.totpSecret, c.totpLastCounter = prevSecret, prevCounter
		return err
	}
	c.clearWarningsLocked("totp_secret", "totp_last_counter")
	return nil
}

// EnableTOTP atomically checks 2FA is still disabled, stores the secret
// with its enrollment counter, and bumps the session version — all in
// one persist, so enrolling revokes every other session and two racing
// enrollments cannot both win. Returns the new session version.
func (c *Config) EnableTOTP(secret string, counter int64) (int64, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.EnableTOTPLocked(secret, counter)
}

// EnableTOTPLocked is EnableTOTP for a caller already holding
// LockWrites (step-up verified inside the same lock).
func (c *Config) EnableTOTPLocked(secret string, counter int64) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.totpSecret != "" {
		return c.sessionVersion, ErrTOTPAlreadyEnabled
	}
	prevCounter, prevSV, prevKey := c.totpLastCounter, c.sessionVersion, c.secretKey
	c.totpSecret = secret
	c.totpLastCounter = counter
	if err := c.bumpSVLocked(); err != nil {
		c.totpSecret, c.totpLastCounter = "", prevCounter
		return prevSV, err
	}
	if err := c.persistLockedBestEffortBak(); err != nil {
		if IsConfigWriteLanded(err) {
			return c.sessionVersion, err
		}
		c.totpSecret, c.totpLastCounter, c.sessionVersion, c.secretKey = "", prevCounter, prevSV, prevKey
		return prevSV, err
	}
	c.clearWarningsLocked("totp_secret", "totp_last_counter")
	return c.sessionVersion, nil
}

// DisableTOTP atomically checks 2FA is still enabled, clears it, and
// bumps the session version in one persist. Returns the new version.
func (c *Config) DisableTOTP() (int64, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.DisableTOTPLocked()
}

// DisableTOTPLocked is DisableTOTP for a caller already holding
// LockWrites (step-up verified inside the same lock).
func (c *Config) DisableTOTPLocked() (int64, error) {
	return c.DisableTOTPWithTOTPLocked(0, false, "")
}

// DisableTOTPWithTOTPLocked is DisableTOTPLocked plus deferred
// step-up TOTP consumption validated in the same critical
// section and single persist: the counter the proof proved is
// checked fresh against the secret being disabled, then the
// secret+counter clear together — no separate consume persist
// before the disable persist.
func (c *Config) DisableTOTPWithTOTPLocked(totpCounter int64, consumeTOTP bool, totpSecretHash string) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.totpSecret == "" {
		return c.sessionVersion, ErrTOTPNotEnabled
	}
	if err := c.validateTOTPConsumeLocked(totpCounter, consumeTOTP, totpSecretHash); err != nil {
		return c.sessionVersion, err
	}
	prevSecret, prevCounter, prevSV, prevKey := c.totpSecret, c.totpLastCounter, c.sessionVersion, c.secretKey
	c.totpSecret = ""
	c.totpLastCounter = 0
	if err := c.bumpSVLocked(); err != nil {
		c.totpSecret, c.totpLastCounter = prevSecret, prevCounter
		return prevSV, err
	}
	if err := c.persistLockedBestEffortBak(); err != nil {
		if IsConfigWriteLanded(err) {
			// TOTP disable landed on disk and stays disabled
			// in memory; a restart must not revive it as a
			// surprise — it is already the live state.
			return c.sessionVersion, err
		}
		c.totpSecret, c.totpLastCounter, c.sessionVersion, c.secretKey = prevSecret, prevCounter, prevSV, prevKey
		return prevSV, err
	}
	c.clearWarningsLocked("totp_secret", "totp_last_counter")
	return c.sessionVersion, nil
}

// ConsumeTOTPCounter records a successfully verified TOTP counter and
// reports whether it was fresh. expectedSecretHash is
// TOTPSecretHash of the secret the code was verified against. A counter at or below the last accepted
// one is a replay and is rejected. The update is persisted before
// returning true, so a restart cannot reopen the replay window.
// TOTPConsumeResult distinguishes why a verified counter was not
// consumed, so callers can answer journal-pending (a server state
// the admin did not cause, and must not burn failure budget or be
// reported as a wrong code) differently from a replay.
type TOTPConsumeResult int

const (
	TOTPConsumed TOTPConsumeResult = iota
	TOTPReplayOrMismatch
	TOTPJournalPending
	TOTPPersistFailed
)

func (c *Config) ConsumeTOTPCounter(counter int64, expectedSecretHash string) bool {
	// writeMu like every other config mutator: the counter persist
	// must serialize with whole multi-step mutations (settings CAS,
	// backup import, TOTP enable/disable), not just with the mu
	// critical sections inside them — otherwise a consume could
	// persist a snapshot of state a concurrent mutation is midway
	// through replacing. Callers already holding LockWrites (backup
	// export/import and the other step-up-bound handlers) use
	// ConsumeTOTPCounterLocked.
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.ConsumeTOTPCounterLocked(counter, expectedSecretHash)
}

// ConsumeTOTPCounterResult is ConsumeTOTPCounter with the refusal
// reason (see TOTPConsumeResult).
func (c *Config) ConsumeTOTPCounterResult(counter int64, expectedSecretHash string) TOTPConsumeResult {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.ConsumeTOTPCounterLockedResult(counter, expectedSecretHash)
}

// ConsumeTOTPCounterLocked is ConsumeTOTPCounter for a caller already
// holding LockWrites.
func (c *Config) ConsumeTOTPCounterLocked(counter int64, expectedSecretHash string) bool {
	return c.ConsumeTOTPCounterLockedResult(counter, expectedSecretHash) == TOTPConsumed
}

// ConsumeTOTPCounterLockedResult is ConsumeTOTPCounterLocked with
// the refusal reason.
func (c *Config) ConsumeTOTPCounterLockedResult(counter int64, expectedSecretHash string) TOTPConsumeResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Bound to the secret the code was verified against: if TOTP
	// was disabled/re-enrolled (or a backup with a different secret
	// imported) between verification and here, consuming the
	// counter would poison the new secret's replay ledger and lock
	// out its current code.
	if c.totpSecret == "" || expectedSecretHash == "" ||
		TOTPSecretHash(c.totpSecret) != expectedSecretHash ||
		counter <= c.totpLastCounter {
		return TOTPReplayOrMismatch
	}
	if c.journalPending {
		// Checked before mutating: the counter persist would fail
		// closed anyway, but the caller needs to know this is the
		// journal state, not a wrong/replayed code.
		return TOTPJournalPending
	}
	prev := c.totpLastCounter
	c.totpLastCounter = counter
	if err := c.persistLockedNoBak(); err != nil {
		if IsConfigWriteLanded(err) {
			// The counter landed and stays consumed (replay
			// protection holds in memory and on disk); the
			// login still fails closed because durability
			// is unconfirmed, and the next code works once
			// discharge succeeds.
			return TOTPPersistFailed
		}
		c.totpLastCounter = prev
		if errors.Is(err, ErrJournalPending) {
			return TOTPJournalPending
		}
		return TOTPPersistFailed
	}
	return TOTPConsumed
}

// ReloadFromDisk re-reads oauth_config.json after an external replacement
// (backup import). Values from the file win; environment overrides still
// apply inside loadConfigFile.
func (c *Config) ReloadFromDisk() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.ReloadFromDiskLocked()
}

// ReloadFromDiskLocked is ReloadFromDisk for a caller already holding
// LockWrites. The new configuration is loaded into a fresh struct and
// its mutable fields are swapped in under c.mu only after it parses,
// so a failed reload leaves the live configuration completely
// untouched. Immutable fields (paths, port, domain, mutex identities)
// are never rewritten — a whole-struct assignment would race with
// lock-free getters of those fields and could swap the token mutex
// identity out from under a holder. Secrets are not ensured/minted
// here: backup import validates keys before installing, and rollback
// restores a config that was already live; minting during reload
// could seal restored data under a brand-new key.
func (c *Config) ReloadFromDiskLocked() error {
	fresh := &Config{
		mu:             c.mu,
		writeMu:        c.writeMu,
		tokenMu:        c.tokenMu,
		secretKey:      "SUPER_SECRET_SECURITY_KEY_CHANGE_ME",
		rootFolderID:   "YOUR_SHARED_ROOT_FOLDER_ID_HERE",
		adminUsername:  "admin",
		maxUploadBytes: c.maxUploadBytes,
		uploadTmpDir:   c.uploadTmpDir,
		credentialsDir: c.credentialsDir,
		staticDir:      c.staticDir,
		baseDir:        c.baseDir,
		path:           c.path,
		port:           c.port,
		bindAddr:       c.bindAddr,
		appDomain:      c.appDomain,
		appDomainSet:   c.appDomainSet,
		apiHost:        c.apiHost,
		revokedJTIs:    map[string]int64{},
	}
	if err := fresh.loadConfigFile(); err != nil {
		return err
	}
	if len(fresh.secretKey) < 32 || fresh.secretKey == "SUPER_SECRET_SECURITY_KEY_CHANGE_ME" {
		return fmt.Errorf("reloaded config has no usable secret_key (minimum 32 characters); refusing to swap it in")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// journalPending / journalCleanupPending / memoryRevokedJTIs
	// are process state, not file state: a reload (import install
	// or rollback) neither clears a prepared-journal block nor
	// resurrects a token logged out in this process. Only restart
	// recovery discharges journalPending.
	c.strictTrial, c.recovery = fresh.strictTrial, fresh.recovery
	c.warnings = fresh.warnings
	c.fileTokenKey = fresh.fileTokenKey
	c.clientSecretUndecryptable = fresh.clientSecretUndecryptable
	c.totpSecretUndecryptable = fresh.totpSecretUndecryptable
	c.revokedJTIs = fresh.revokedJTIs
	c.envTokenKey = fresh.envTokenKey
	c.envAdminDomainOnly = fresh.envAdminDomainOnly
	c.envBackendURL = fresh.envBackendURL
	c.envAuthURL = fresh.envAuthURL
	c.envCap = fresh.envCap
	c.envAdminDomainOnlyValue = fresh.envAdminDomainOnlyValue
	c.envBackendURLValue = fresh.envBackendURLValue
	c.envAuthURLValue = fresh.envAuthURLValue
	c.envCapValue = fresh.envCapValue
	c.fileHash, c.fileExists, c.fileCanonical = fresh.fileHash, fresh.fileExists, fresh.fileCanonical
	c.fileRawKeysClean = fresh.fileRawKeysClean
	c.secretKey = fresh.secretKey
	c.tokenKey = fresh.tokenKey
	c.rootFolderID = fresh.rootFolderID
	c.clientID = fresh.clientID
	c.clientSecret = fresh.clientSecret
	c.redirectURI = fresh.redirectURI
	c.adminPasswordHash = fresh.adminPasswordHash
	c.mustChangePassword = fresh.mustChangePassword
	c.mustChangePasswordOverride = fresh.mustChangePasswordOverride
	c.adminUsername = fresh.adminUsername
	c.sessionVersion = fresh.sessionVersion
	c.totpSecret = fresh.totpSecret
	c.totpLastCounter = fresh.totpLastCounter
	c.primaryDownloadAccount = fresh.primaryDownloadAccount
	c.accountStorageCapBytes = fresh.accountStorageCapBytes
	c.capConfigured = fresh.capConfigured
	c.backendURL = fresh.backendURL
	c.authURL = fresh.authURL
	c.adminDomainOnly = fresh.adminDomainOnly
	// Memory now matches the file by construction, so any
	// landed-write tracking is discharged as a divergence
	// question and the reloaded state is the durable baseline.
	// durabilityPending / pendingBakRemoval deliberately
	// survive: they concern directory-fsync confirmation and a
	// secret-bearing .bak in the same directory, and discharge
	// verifies against the new fingerprint before removing it.
	c.landedBaseState, c.landedState = nil, nil
	c.lastDurableState = fresh.lastDurableState
	return nil
}
