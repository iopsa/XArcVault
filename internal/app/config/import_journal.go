package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Backup-import crash journal. A backup import replaces three
// things that cannot be renamed atomically together —
// oauth_config.json, credentials/oauth_tokens.json and the
// service-account files — so before mutating any of them the
// importer writes this journal (0600, fsynced, next to the
// config) holding the exact pre-import bytes of all three.
// Phases:
//
//   - "prepared": written before the first mutation, with a
//     no-replace create — a second import (or a leftover journal
//     from a crashed one) can never overwrite the snapshot a
//     pending recovery still needs. If the process dies (crash,
//     kill, power loss) anywhere before the import verifies, the
//     next startup (loadCommon, i.e. Load / LoadRecovery, under
//     the credentials lock) restores the pre-import snapshot
//     from the journal and removes it, instead of starting on a
//     mix of old config + restored tokens (or vice versa) that
//     may be undecryptable or resurrect revoked sessions.
//   - "committed": after the import fully verified, the importer
//     calls MarkCommitted, which durably creates a separate
//     committed-marker file (O_EXCL + fsync + directory fsync)
//     before anything is cleaned up or success is reported. The
//     marker — not a rewrite of the journal — is the commit
//     point, so there is no ambiguous window where a crash could
//     resurrect the "prepared" journal after success was
//     reported, or a "committed" journal after a rollback.
//     Startup recovery with the marker present (or a legacy
//     journal whose phase field already says "committed") only
//     cleans up; it never rolls back an import the operator was
//     told succeeded. Clear also creates the marker before
//     deleting a prepared journal (after a successful in-process
//     rollback), so a crash mid-Clear can only resurrect a
//     committed cleanup, never a second rollback over state
//     changed since.
//
// The journal contains the same secrets as the config/token
// store, so it is 0600 and deleted on success, on in-process
// rollback, and by startup recovery. It is a crash net, not a
// retained backup. In-process rollback on error still happens
// first (handlers/backup.go); the journal only covers the
// process dying before rollback could run.
//
// Recovery validates the journal before touching anything: its
// ConfigPath must be the config actually being loaded, its
// token store must be <credentials>/oauth_tokens.json in the
// credentials directory being locked, and every service-account
// snapshot name must be a plain .json filename (no traversal,
// no oauth_tokens.json / config filename, no folded duplicates)
// holding service-account JSON. An invalid journal is a startup
// error with the journal kept and nothing deleted or restored.

const (
	ImportJournalPrepared  = "prepared"
	ImportJournalCommitted = "committed"
)

// ErrImportJournalExists reports that a prepared (or committed
// but not yet cleaned) import journal already exists: a previous
// import crashed or is still in flight, and its snapshot must be
// recovered (restart) or manually resolved before another import
// may start. WriteImportJournal never overwrites it.
var ErrImportJournalExists = errors.New("a backup import journal already exists; restart the server to run journal recovery (or inspect and remove the journal manually) before importing again")

// ErrImportJournalTooLarge reports that the marshaled journal
// would exceed maxImportJournalBytes, the cap startup recovery
// enforces when reading it back. Writing such a journal would
// brick the next startup (recovery refuses to read it), so the
// write is refused before anything is touched instead; the
// importer must shrink the snapshot (fewer/smaller service
// accounts, token store or config) and retry.
var ErrImportJournalTooLarge = errors.New("backup import journal snapshot is too large")

// ErrImportJournalCommitAmbiguous reports that MarkCommitted
// failed AND the committed marker could not be durably removed
// again (removal or its directory fsync failed, or an existing
// marker could not be classified/confirmed), so the import may
// already be committed as far as startup recovery is concerned.
// The caller must NOT roll back in this case (recovery would
// treat the rolled-back state as a completed import); it should
// report the import as committed-but-unverified and let the
// next startup clean up. This is distinct from a plain
// MarkCommitted error, which guarantees the marker is absent,
// its absence is durable, and rollback is safe.
var ErrImportJournalCommitAmbiguous = errors.New("backup import journal commit state is ambiguous (committed marker could not be durably removed); do not roll back")

// ImportJournal is the pre-import snapshot. []byte fields marshal
// as base64 in the journal file.
type ImportJournal struct {
	Version int    `json:"version"`
	Phase   string `json:"phase"`
	// ConfigPath is the resolved oauth_config.json path; the
	// journal file lives beside it.
	ConfigPath   string `json:"config_path"`
	ConfigExists bool   `json:"config_exists"`
	Config       []byte `json:"config,omitempty"`
	TokensPath   string `json:"tokens_path"`
	TokensExists bool   `json:"tokens_exists"`
	Tokens       []byte `json:"tokens,omitempty"`
	// CredentialsDir + ServiceAccounts (filename -> exact bytes)
	// snapshot the service-account set. ServiceAccountsManaged is
	// false when the backup carried no service_accounts field
	// (existing files kept, never touched by the import), in
	// which case recovery leaves the directory alone.
	CredentialsDir         string            `json:"credentials_dir"`
	ServiceAccountsManaged bool              `json:"service_accounts_managed"`
	ServiceAccounts        map[string][]byte `json:"service_accounts,omitempty"`
}

// ImportJournalPath returns the journal path for a config path.
func ImportJournalPath(configPath string) string {
	return configPath + ".import-journal"
}

// ImportJournalCommittedMarkerPath returns the committed-marker
// path for a config path (see MarkCommitted).
func ImportJournalCommittedMarkerPath(configPath string) string {
	return configPath + ".import-journal.committed"
}

// foldJournalFilename is the comparison form for service-account
// filenames (NFC + full Unicode case folding), mirroring
// drive.FoldServiceAccountFilename — duplicated because config
// cannot import drive (drive imports config).
var journalFilenameFolder = cases.Fold()

func foldJournalFilename(name string) string {
	return norm.NFC.String(journalFilenameFolder.String(norm.NFC.String(name)))
}

// canonicalJournalPath resolves a path (absolute, symlinks in the
// final component and parents) for identity comparison.
func canonicalJournalPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return resolveConfigPath(abs)
}

// canonicalJournalDirOfFile resolves only the parent directory of
// path, keeping the base name: the token store may legitimately
// be a symlink, and recovery replaces the link itself (atomic
// rename), so its target is not part of its identity.
func canonicalJournalDirOfFile(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	dir, err := resolveConfigPath(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(abs)), nil
}

// validateServiceAccountSnapshotName checks one snapshot filename
// before it is ever used to write or delete a file: a plain
// .json basename, no traversal or separators (either OS), no
// control characters, and never the token store or the config
// file (folded, so case/normalization variants count too).
func validateServiceAccountSnapshotName(name, configPath string) error {
	if name == "" || !utf8.ValidString(name) || name != filepath.Base(name) ||
		strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
		return fmt.Errorf("service account filename %q is invalid (not valid UTF-8 or not a plain filename), so it cannot be snapshotted for import rollback; rename the file in the credentials directory to a plain UTF-8 .json name, then restart or import again", name)
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return fmt.Errorf("journal service account filename %q is invalid", name)
		}
	}
	folded := foldJournalFilename(name)
	if !strings.HasSuffix(folded, ".json") || folded == ".json" {
		return fmt.Errorf("journal service account filename %q does not end in .json", name)
	}
	if folded == "oauth_tokens.json" || folded == "oauth_config.json" ||
		folded == foldJournalFilename(filepath.Base(configPath)) {
		return fmt.Errorf("journal service account filename %q is a reserved config/token filename", name)
	}
	return nil
}

// validate checks the journal's internal consistency: paths
// present and related as the importer writes them (token store
// inside the credentials directory), snapshot names valid and
// folded-unique, payloads consistent with their Exists flags,
// and service-account payloads actually service-account JSON.
// It runs before any write or deletion, on both the write and
// the recovery path.
func (j *ImportJournal) validate() error {
	if j.ConfigPath == "" || j.TokensPath == "" || j.CredentialsDir == "" {
		return fmt.Errorf("journal is missing config/tokens/credentials paths")
	}
	if filepath.Base(j.TokensPath) != "oauth_tokens.json" {
		return fmt.Errorf("journal tokens path %q is not an oauth_tokens.json", j.TokensPath)
	}
	credDir, err := canonicalJournalPath(j.CredentialsDir)
	if err != nil {
		return fmt.Errorf("journal credentials directory: %w", err)
	}
	tokensPath, err := canonicalJournalDirOfFile(j.TokensPath)
	if err != nil {
		return fmt.Errorf("journal tokens path: %w", err)
	}
	if tokensPath != filepath.Join(credDir, "oauth_tokens.json") {
		return fmt.Errorf("journal tokens path %q is not inside its credentials directory %q", j.TokensPath, j.CredentialsDir)
	}
	if j.ConfigExists && len(j.Config) == 0 {
		return fmt.Errorf("config file %q is empty (0 bytes), so it cannot be snapshotted for import rollback; restore %s from a backup (or remove the empty file for a fresh install), then restart or import again", filepath.Base(j.ConfigPath), filepath.Base(j.ConfigPath))
	}
	if !j.ConfigExists && len(j.Config) > 0 {
		return fmt.Errorf("journal config snapshot is inconsistent (exists=false, %d bytes)", len(j.Config))
	}
	if j.TokensExists && len(j.Tokens) == 0 {
		return fmt.Errorf("token store %q is empty (0 bytes), so it cannot be snapshotted for import rollback; restore oauth_tokens.json from a backup (or remove the empty file if no accounts are connected), then restart or import again", filepath.Base(j.TokensPath))
	}
	if !j.TokensExists && len(j.Tokens) > 0 {
		return fmt.Errorf("journal token snapshot is inconsistent (exists=false, %d bytes)", len(j.Tokens))
	}
	if !j.ServiceAccountsManaged && len(j.ServiceAccounts) > 0 {
		return fmt.Errorf("journal carries service accounts but is not marked as managing them")
	}
	seen := map[string]string{}
	// Sorted: the refusal must deterministically name the same
	// problem file, not whichever the map yielded first.
	names := make([]string, 0, len(j.ServiceAccounts))
	for name := range j.ServiceAccounts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		data := j.ServiceAccounts[name]
		if err := validateServiceAccountSnapshotName(name, j.ConfigPath); err != nil {
			return err
		}
		folded := foldJournalFilename(name)
		if prev, dup := seen[folded]; dup {
			return fmt.Errorf("service account files %q and %q collide on a case- or normalization-insensitive filesystem, so the pre-import state cannot be snapshotted safely; rename or remove one of them in the credentials directory, then restart or import again", prev, name)
		}
		seen[folded] = name
		var probe struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(data, &probe) != nil || probe.Type != "service_account" {
			return fmt.Errorf("service account file %q does not hold service-account JSON, so it cannot be snapshotted for import rollback; fix or remove %q in the credentials directory, then restart or import again", name, name)
		}
	}
	return nil
}

// validateAgainst checks the journal belongs to the config (and,
// when expectedCredDir is non-empty, the credentials directory)
// actually being loaded — a journal copied from another install,
// or left behind after the config/credentials paths moved, must
// not restore its snapshot over this install's files.
func (j *ImportJournal) validateAgainst(configPath, expectedCredDir string) error {
	if err := j.validate(); err != nil {
		return err
	}
	wantConfig, err := canonicalJournalPath(configPath)
	if err != nil {
		return err
	}
	gotConfig, err := canonicalJournalPath(j.ConfigPath)
	if err != nil {
		return err
	}
	if gotConfig != wantConfig {
		return fmt.Errorf("journal belongs to config %q, not the config being loaded (%q)", j.ConfigPath, configPath)
	}
	if expectedCredDir != "" {
		wantCred, err := canonicalJournalPath(expectedCredDir)
		if err != nil {
			return err
		}
		gotCred, err := canonicalJournalPath(j.CredentialsDir)
		if err != nil {
			return err
		}
		if gotCred != wantCred {
			return fmt.Errorf("journal belongs to credentials directory %q, not the configured one (%q); restore the original CREDENTIALS_DIR or resolve the journal manually", j.CredentialsDir, expectedCredDir)
		}
	}
	return nil
}

// WriteImportJournal writes the journal in "prepared" phase
// (temp file + fsync + no-replace link into place + directory
// fsync, 0600). It refuses with ErrImportJournalExists when a
// journal (or a committed marker with its journal) already
// exists — overwriting it would destroy the only snapshot a
// pending recovery needs. A stale committed marker WITHOUT a
// journal (a previous Clear that died after deleting the
// journal) is cleaned up first, since it would otherwise make
// the new prepared journal look committed. The importer must
// call it before the first mutation and abort the import if it
// fails.
func WriteImportJournal(j *ImportJournal) error {
	if err := j.validate(); err != nil {
		return err
	}
	j.Version = 1
	j.Phase = ImportJournalPrepared
	// Size guard before any mutation (even stale-marker
	// cleanup): a journal over the recovery read cap must
	// never be written (see ErrImportJournalTooLarge).
	data, err := j.marshalCapped()
	if err != nil {
		return err
	}
	journalPath := ImportJournalPath(j.ConfigPath)
	markerPath := ImportJournalCommittedMarkerPath(j.ConfigPath)
	if _, err := os.Lstat(markerPath); err == nil {
		if _, jerr := os.Lstat(journalPath); jerr == nil {
			return ErrImportJournalExists
		} else if !os.IsNotExist(jerr) {
			return jerr
		}
		// Stale marker, no journal: the previous import committed
		// and its journal is already gone; removing the marker is
		// the cleanup its Clear did not finish.
		if err := RemoveAndSyncDir(markerPath); err != nil {
			return fmt.Errorf("removing stale committed import marker %s: %w", pathForLog(markerPath), err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return writeFileAtomicSyncNoReplace(journalPath, data)
}

// writeFileAtomicSyncNoReplace is writeFileAtomicSync with a
// no-replace final step: the temp file is hard-linked into place
// (link(2) fails with EEXIST instead of replacing), so an
// existing destination is never overwritten, even racing another
// writer. Filesystems without hard links fall back to an
// existence check + rename (the instance/credentials locks make
// that race theoretical for the journal's callers).
func writeFileAtomicSyncNoReplace(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmpFile, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	// The temp holds the full journal (every stored secret):
	// its removal is fsynced, or a crash could resurrect it
	// beside the journal. After a successful link the journal
	// entry is synced first (below), then the temp name is
	// removed and synced again; on failure paths the deferred
	// removal+sync is best-effort (startup stale-temp cleanup
	// is the backstop).
	landed := false
	defer func() {
		if landed {
			return // removed + synced on the success path
		}
		if err := os.Remove(tmp); err == nil {
			_ = syncDir(dir)
		}
	}()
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
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrImportJournalExists
		}
		if _, serr := os.Lstat(path); serr == nil {
			return ErrImportJournalExists
		} else if !os.IsNotExist(serr) {
			return serr
		}
		log.Printf("WARNING: hard link unavailable for %s (%s); falling back to check-then-rename", pathForLog(path), errForLog(err))
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
	}
	if err := syncDir(dir); err != nil {
		// The journal has LANDED (link/rename succeeded); only
		// its directory entry's durability is in doubt. The
		// caller must treat this exactly like a pre-existing
		// journal — a prepared journal is on disk and startup
		// recovery may roll back to it — never as a clean
		// "nothing was touched" abort.
		return fmt.Errorf("%w (journal written but fsyncing directory %s failed: %v)", ErrImportJournalExists, dir, err)
	}
	landed = true
	// Remove the temp name (a second hard link to the journal
	// inode) and fsync that removal: without it a crash can
	// resurrect the secret-bearing temp. A failure here is not
	// an import failure — the journal is durable — so warn and
	// let stale-temp cleanup finish it.
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		log.Printf("WARNING: could not remove import journal temp %s (%s); it contains secrets and will be cleaned at next startup", pathForLog(tmp), errForLog(err))
	} else if err := syncDir(dir); err != nil {
		log.Printf("WARNING: fsyncing directory %s after removing import journal temp failed (%s); the temp may reappear after a crash and will be cleaned at next startup", pathForLog(dir), errForLog(err))
	}
	return nil
}

// cleanupStaleImportJournalTemps removes leftover journal
// atomic-write temps (".<config>.import-journal.tmp-<random>")
// beside the journal. The server's stale-secret-temp cleanup
// covers the config/token/service-account bases but not the
// journal base, so a crash mid-journal-write (or a temp whose
// removal fsync failed) left a full secret snapshot behind
// indefinitely; recovery — which runs under the instance /
// credentials lock at startup, when no live import owns a
// temp — cleans exactly that shape and fsyncs the removal.
// Only the journal base is matched: a user's own
// ".notes.tmp-1" in a shared directory is never touched.
func cleanupStaleImportJournalTemps(configPath string) {
	dir := filepath.Dir(configPath)
	prefix := "." + filepath.Base(ImportJournalPath(configPath)) + ".tmp-"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	removed := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, prefix) {
			continue
		}
		suffix := name[len(prefix):]
		if suffix == "" {
			continue
		}
		ours := true
		for i := 0; i < len(suffix); i++ {
			c := suffix[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
				ours = false
				break
			}
		}
		if !ours {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err == nil {
			removed++
		} else {
			log.Printf("WARNING: could not remove stale import journal temp %s (%s); it contains secrets — remove it manually", pathForLog(name), errForLog(err))
		}
	}
	if removed > 0 {
		if err := syncDir(dir); err != nil {
			log.Printf("WARNING: removed %d stale import journal temp(s) but fsyncing %s failed (%s); they may reappear after a crash", removed, pathForLog(dir), errForLog(err))
		} else {
			log.Printf("WARNING: removed %d stale import journal temp file(s) (interrupted backup import write)", removed)
		}
	}
}

// journalSizeBounds returns lower/upper bounds on the marshaled
// journal size (+ trailing newline) without marshaling: []byte
// fields marshal as exact-length base64, strings marshal to at
// least their length and at most 6 bytes per input byte
// (\u00XX escaping; invalid UTF-8 becomes the 6-byte \ufffd),
// plus fixed field-name overhead. The cheap precheck matters:
// the snapshot can approach the 64 MiB cap, and fully marshaling
// it just to discover it is over the cap allocates the very
// memory the cap exists to bound (twice, with the pre-consume
// check). Only a snapshot whose bounds straddle the cap pays
// for the exact marshal.
func (j *ImportJournal) journalSizeBounds() (lower, upper int64) {
	b64 := func(n int) int64 {
		if n == 0 {
			return 0
		}
		return int64((n + 2) / 3 * 4)
	}
	str := func(s string) {
		lower += int64(len(s)) + 2
		upper += int64(len(s))*6 + 2
	}
	// Fixed overhead: field names, punctuation, numbers,
	// booleans, trailing newline. Deliberately generous for
	// the upper bound, minimal for the lower.
	lower, upper = 64, 512
	str(j.Phase)
	str(j.ConfigPath)
	str(j.TokensPath)
	str(j.CredentialsDir)
	lower += b64(len(j.Config)) + b64(len(j.Tokens))
	upper += b64(len(j.Config)) + b64(len(j.Tokens))
	for name, data := range j.ServiceAccounts {
		str(name)
		lower += b64(len(data)) + 2
		upper += b64(len(data)) + 2
	}
	return lower, upper
}

func (j *ImportJournal) tooLargeError(size int64) error {
	return fmt.Errorf("%w: %d bytes, over the %d-byte recovery cap; remove service accounts or shrink the token store/config and import again", ErrImportJournalTooLarge, size, maxImportJournalBytes)
}

// marshalCapped marshals the journal exactly as written to disk
// (trailing newline included) and refuses a result over
// maxImportJournalBytes: recovery caps its read at that size, so
// an oversized journal on disk could never be recovered from.
// The lower-bound precheck refuses a predictably oversized
// snapshot before allocating its full marshal.
func (j *ImportJournal) marshalCapped() ([]byte, error) {
	if lower, _ := j.journalSizeBounds(); lower > maxImportJournalBytes {
		return nil, j.tooLargeError(lower)
	}
	data, err := json.Marshal(j)
	if err != nil {
		return nil, err
	}
	if len(data)+1 > maxImportJournalBytes {
		return nil, j.tooLargeError(int64(len(data) + 1))
	}
	return append(data, '\n'), nil
}

// ValidateImportJournal reports whether WriteImportJournal
// would refuse j — full validation (paths, snapshot-name
// validity and folded uniqueness, payload/Exists consistency,
// service-account JSON) plus the size cap — without writing
// anything or mutating j. The importer checks it before
// consuming its step-up TOTP code, so every predictable refusal
// (a folded-duplicate or non-UTF-8 service-account filename in
// the current state, an empty token store, an oversized
// snapshot) is a clean refusal that does not burn the one-time
// code; WriteImportJournal re-validates as the backstop. The
// size check uses journalSizeBounds and only marshals when the
// bounds straddle the cap.
func ValidateImportJournal(j *ImportJournal) error {
	probe := *j
	probe.Version = 1
	probe.Phase = ImportJournalPrepared
	if err := probe.validate(); err != nil {
		return err
	}
	lower, upper := probe.journalSizeBounds()
	if lower > maxImportJournalBytes {
		return probe.tooLargeError(lower)
	}
	if upper <= maxImportJournalBytes {
		return nil
	}
	_, err := probe.marshalCapped()
	return err
}

// ValidateImportJournalSize reports whether WriteImportJournal
// would refuse j for size, without writing anything or mutating
// j. Kept for callers that only need the size verdict; the
// importer uses ValidateImportJournal (full validation).
func ValidateImportJournalSize(j *ImportJournal) error {
	probe := *j
	probe.Version = 1
	probe.Phase = ImportJournalPrepared
	lower, upper := probe.journalSizeBounds()
	if lower > maxImportJournalBytes {
		return probe.tooLargeError(lower)
	}
	if upper <= maxImportJournalBytes {
		return nil
	}
	_, err := probe.marshalCapped()
	return err
}

func (j *ImportJournal) write() error {
	// Capped like the initial write: the committed-phase rewrite
	// must not push a journal that fit at write time over the
	// recovery read cap ("committed" is one byte longer than
	// "prepared"). MarkCommitted treats this as best-effort —
	// the marker is authoritative.
	data, err := j.marshalCapped()
	if err != nil {
		return err
	}
	return writeFileAtomicSync(ImportJournalPath(j.ConfigPath), data)
}

// committedMarkerSyncDir fsyncs the marker's directory. A var
// only so tests can inject the fsync failures the ambiguous-
// commit contract is defined by; production never reassigns it.
var committedMarkerSyncDir = syncDir

// createCommittedMarker durably creates the committed marker
// (O_EXCL, fsync, directory fsync). An already-existing regular
// marker is success (idempotent commit/clear). On failure after
// the marker was created it tries to remove the marker again
// (un-commit) and fsync that removal, so the caller may safely
// roll back; if the removal or its fsync also fails — any doubt
// that the marker is durably absent, since a crash could
// resurrect it over a rolled-back import — the error wraps
// ErrImportJournalCommitAmbiguous. A plain error therefore
// guarantees the marker is absent and its absence is durable.
func (j *ImportJournal) createCommittedMarker() error {
	markerPath := ImportJournalCommittedMarkerPath(j.ConfigPath)
	f, err := os.OpenFile(markerPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			// The marker exists; every failure to classify or
			// durably confirm it is AMBIGUOUS, not plain: the
			// marker is present, so startup recovery may
			// already treat the import as committed and the
			// caller must not roll back over it.
			info, serr := os.Lstat(markerPath)
			if serr != nil {
				return fmt.Errorf("%w: committed marker already exists but checking it failed (%v)", ErrImportJournalCommitAmbiguous, serr)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("%w: committed import marker %s exists and is not a regular file (%s); refusing to guess the import state", ErrImportJournalCommitAmbiguous, pathForLog(markerPath), info.Mode().Type())
			}
			// Already committed; make sure the marker's
			// existence is durable before relying on it.
			if serr := committedMarkerSyncDir(filepath.Dir(j.ConfigPath)); serr != nil {
				return fmt.Errorf("%w: committed marker already exists but fsyncing its directory failed (%v)", ErrImportJournalCommitAmbiguous, serr)
			}
			return nil
		}
		// Any other initial-open failure (EACCES, EROFS, ...)
		// proves nothing about a pre-existing marker: one left
		// by an earlier ambiguous attempt may already be
		// committed, and a plain error would let the caller
		// roll back over it. Classify by existence, exactly
		// like the EEXIST branch: only a marker provably AND
		// durably absent (Lstat NotExist plus a directory
		// fsync) is a plain, rollback-safe
		// error; present-but-unclassifiable, non-regular, or
		// present-but-not-durably-confirmed is ambiguous, and
		// a present regular marker whose directory fsyncs is
		// simply already committed.
		info, serr := os.Lstat(markerPath)
		if serr != nil {
			if os.IsNotExist(serr) {
				// Absent now is not absent durably: a marker
				// created by an earlier attempt whose
				// directory entry was never fsynced could
				// be resurrected by a crash over the
				// rolled-back state. The plain-error
				// contract is durable absence, so fsync
				// the directory first; only then is
				// rollback safe.
				if derr := committedMarkerSyncDir(filepath.Dir(j.ConfigPath)); derr != nil {
					return fmt.Errorf("%w: creating committed marker failed (%v), marker is absent but fsyncing its directory to confirm durable absence failed (%v)", ErrImportJournalCommitAmbiguous, err, derr)
				}
				return err
			}
			return fmt.Errorf("%w: creating committed marker failed (%v) and checking for an existing marker failed (%v)", ErrImportJournalCommitAmbiguous, err, serr)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: creating committed marker failed (%v) and an existing marker is not a regular file (%s)", ErrImportJournalCommitAmbiguous, err, info.Mode().Type())
		}
		if serr := committedMarkerSyncDir(filepath.Dir(j.ConfigPath)); serr != nil {
			return fmt.Errorf("%w: creating committed marker failed (%v) and fsyncing the existing marker's directory failed (%v)", ErrImportJournalCommitAmbiguous, err, serr)
		}
		return nil
	}
	// fail un-commits after any failure past creation (write,
	// file fsync, close, directory fsync): remove the marker
	// AND fsync the removal. Only when both succeed is the
	// plain cause returned (rollback safe); a removal or
	// removal-fsync failure is ambiguous — the marker may
	// survive or be resurrected by a crash, so the caller must
	// not roll back. Closing f again here is harmless when the
	// close itself was the failure.
	fail := func(cause error) error {
		_ = f.Close()
		if rerr := os.Remove(markerPath); rerr != nil && !os.IsNotExist(rerr) {
			return fmt.Errorf("%w: creating committed marker failed (%v) and removing it failed (%v)", ErrImportJournalCommitAmbiguous, cause, rerr)
		}
		if serr := committedMarkerSyncDir(filepath.Dir(j.ConfigPath)); serr != nil {
			return fmt.Errorf("%w: creating committed marker failed (%v) and fsyncing its removal failed (%v)", ErrImportJournalCommitAmbiguous, cause, serr)
		}
		return cause
	}
	if _, err := f.WriteString("committed\n"); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		// Close after a successful Sync: the marker content is
		// durable, so only a durably-removed marker makes this
		// a plain (rollback-safe) error.
		return fail(err)
	}
	if err := committedMarkerSyncDir(filepath.Dir(j.ConfigPath)); err != nil {
		// The marker was created and fsynced; only its
		// directory entry's durability failed. Un-commit via
		// fail, whose removal fsync decides plain vs
		// ambiguous — ignoring that second fsync would report
		// rollback-safe while a crash could resurrect the
		// marker over the rolled-back state.
		return fail(err)
	}
	return nil
}

// MarkCommitted durably marks the import committed after it
// fully verified: the committed marker is created and fsynced
// (the commit point), then the journal's phase field is
// rewritten best-effort for human inspection. Only after this
// returns nil may the importer delete the journal/.bak copies
// and report success. A plain error guarantees the marker is
// absent and its absence is durable, so rolling back is safe;
// an error wrapping ErrImportJournalCommitAmbiguous means the
// marker may be present (or resurrected by a crash) and the
// caller must not roll back. Idempotent.
func (j *ImportJournal) MarkCommitted() error {
	if j.ConfigPath == "" {
		return fmt.Errorf("journal has no config path")
	}
	if err := j.createCommittedMarker(); err != nil {
		if errors.Is(err, ErrImportJournalCommitAmbiguous) {
			j.Phase = ImportJournalCommitted
		}
		return err
	}
	j.Phase = ImportJournalCommitted
	// Best-effort: the marker is authoritative, so a failed
	// phase rewrite (or a crash during it) changes nothing —
	// recovery sees marker+prepared or marker+committed and
	// cleans up either way.
	if err := j.write(); err != nil {
		log.Printf("WARNING: rewriting committed import journal phase failed (%s); the committed marker still applies", errForLog(err))
	}
	return nil
}

// Clear removes the journal (after commit, or after a successful
// in-process rollback) crash-safely: the committed marker is
// made durable first, then the journal is removed and the
// directory fsynced, then the marker is removed and fsynced
// again. A crash at any point therefore resurrects at most a
// committed cleanup (marker with or without journal), never a
// prepared rollback over state changed since. Idempotent: a
// missing journal/marker is success.
func (j *ImportJournal) Clear() error {
	_, err := j.clear()
	return err
}

// ClearState is Clear plus whether the committed marker is durable
// (regular file + fsynced directory, see markerDurable) when it
// returns. Callers must split the failure modes: a durable marker
// means startup recovery can only clean up (no rollback,
// no mutation lockout — a cleanup note suffices); marker absent
// with a prepared journal possibly on disk means mutations must
// block until restart recovery.
func (j *ImportJournal) ClearState() (markerPresent bool, err error) {
	return j.clear()
}

// markerDurable reports whether the committed marker is present
// as a regular file AND its directory entry is fsynced, i.e. a
// crash cannot lose the marker while keeping the prepared
// journal. Mere existence is not enough: createCommittedMarker
// can fail ambiguously with the marker created but its directory
// fsync failed, and classifying that as cleanup-only would let
// mutations proceed over a journal a crash could resurrect as
// prepared (rolling those mutations back). Callers may treat
// only a durable marker as "no rollback can happen".
func (j *ImportJournal) markerDurable() bool {
	info, err := os.Lstat(ImportJournalCommittedMarkerPath(j.ConfigPath))
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	// Fsync the marker file itself too: a marker whose content
	// was never synced is still just a name, but recovery only
	// checks presence/shape — the directory entry is what must
	// survive, and syncDir below is the durability proof. The
	// file sync guards filesystems where a zero-length unsynced
	// file can vanish independently.
	if f, ferr := os.Open(ImportJournalCommittedMarkerPath(j.ConfigPath)); ferr == nil {
		serr := f.Sync()
		_ = f.Close()
		if serr != nil {
			return false
		}
	} else {
		return false
	}
	return syncDir(filepath.Dir(j.ConfigPath)) == nil
}

// ImportJournalMarkerDurable reports whether a durable
// committed marker exists beside the journal for configPath
// (regular file + fsynced directory). Existence alone does not
// prove a crash cannot lose the marker while keeping the
// prepared journal, so cleanup-only classification must use
// this, never a bare Lstat.
func ImportJournalMarkerDurable(configPath string) bool {
	j := &ImportJournal{ConfigPath: configPath}
	return j.markerDurable()
}

// clear is Clear plus whether the committed marker is DURABLE
// (see markerDurable) when it returns, so recovery/callers can
// decide whether a Clear failure is safe to serve past (durable
// marker: no re-rollback can happen, cleanup note only) or must
// block mutations / refuse startup (no durable marker: the
// prepared journal could still resurrect).
func (j *ImportJournal) clear() (markerPresent bool, err error) {
	if j.ConfigPath == "" {
		return false, fmt.Errorf("journal has no config path")
	}
	if err := j.createCommittedMarker(); err != nil {
		// Ambiguous creation (marker exists, fsync failed) is
		// NOT cleanup-only until durability is verified; the
		// verification sync may itself succeed now, in which
		// case the marker really is durable.
		return j.markerDurable(), err
	}
	j.Phase = ImportJournalCommitted
	if err := RemoveAndSyncDir(ImportJournalPath(j.ConfigPath)); err != nil {
		return j.markerDurable(), err
	}
	if err := RemoveAndSyncDir(ImportJournalCommittedMarkerPath(j.ConfigPath)); err != nil {
		// Journal removal was already fsynced above, so a
		// resurrected marker is a stale-marker cleanup, never
		// a rollback. Report durable only if the marker is
		// verifiably still there; absent is equally safe but
		// callers key cleanup-pending off this flag, and a
		// possibly-resurrected marker is exactly that note.
		if _, serr := os.Lstat(ImportJournalCommittedMarkerPath(j.ConfigPath)); serr != nil {
			return true, err
		}
		return j.markerDurable(), err
	}
	return false, nil
}

// maxImportJournalBytes caps the journal at startup recovery
// AND at write time (marshalCapped): the journal holds the
// pre-import config + token store + service-account snapshot
// (base64), whose on-disk sizes nothing else bounds, so an
// oversized snapshot must be refused before writing a journal
// recovery would then refuse to read.
const maxImportJournalBytes = 64 << 20

// readJournalFile reads the journal with a size cap and a
// permission/shape check: the journal holds every stored secret,
// is written 0600 as a regular file, and recovery must not
// follow a symlink or trust a group/world-readable (possibly
// planted) file. Errors are wrapped by callers with recovery
// instructions; os.IsNotExist is preserved.
func readJournalFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("backup import journal %s exists and is not a regular file (%s); refusing to follow it", pathForLog(path), info.Mode().Type())
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("backup import journal %s has permissions %04o, want 0600 (it contains secrets); refusing to trust it — inspect it, restore from the .bak copies if present, then remove the journal and restart", pathForLog(path), perm)
	}
	if info.Size() > maxImportJournalBytes {
		return nil, fmt.Errorf("backup import journal %s is %d bytes, over the %d-byte cap; refusing to read it", pathForLog(path), info.Size(), maxImportJournalBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxImportJournalBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxImportJournalBytes {
		return nil, fmt.Errorf("backup import journal %s grew past the %d-byte cap while reading; refusing it", pathForLog(path), maxImportJournalBytes)
	}
	return data, nil
}

// RecoverPendingImport is the startup recovery entry point for
// callers that only know the config path. It acquires the
// credentials lock (for the credentials directory named in the
// journal) around recovery — the caller must not already hold
// that lock, except in the instance/credentials lock-collision
// case where the one held lock file is both. loadCommon uses
// the internal variant with the configured credentials
// directory, which additionally verifies the journal belongs to
// that directory.
// journalRecoveryState is what startup recovery leaves behind
// for the loaded Config to surface: cleanupPending (a committed
// journal/marker/.bak could not be fully removed — secrets may
// linger, mutations are safe) and pending (a prepared journal
// may still resurrect — mutations must block). Only one is set.
type journalRecoveryState struct {
	cleanupPending bool
	pending        bool
}

func RecoverPendingImport(configPath string) error {
	_, err := recoverPendingImportState(configPath)
	return err
}

func recoverPendingImportState(configPath string) (journalRecoveryState, error) {
	journalPath := ImportJournalPath(configPath)
	data, err := readJournalFile(journalPath)
	if err != nil {
		if os.IsNotExist(err) {
			// No journal: at most a stale committed marker to
			// clean (handled inside).
			return recoverPendingImport(configPath, "")
		}
		return journalRecoveryState{}, fmt.Errorf("reading backup import journal %s: %w", journalPath, err)
	}
	var peek ImportJournal
	if json.Unmarshal(data, &peek) != nil || peek.CredentialsDir == "" {
		// Corrupt/unreadable journal: recovery refuses without
		// mutating anything, so no lock is needed to report it.
		return recoverPendingImport(configPath, "")
	}
	return recoverPendingImportUnderCredentialsLock(configPath, peek.CredentialsDir)
}

// recoverPendingImportUnderCredentialsLock runs recovery under
// the credentials lock so a second process sharing the
// credentials directory (different config, holding that lock
// for its lifetime) cannot have its live token/service-account
// state rolled back underneath it: if the lock is held,
// recovery refuses and startup fails instead. The lock is
// released after recovery; the server then acquires it for its
// own lifetime, and a process that slips in between simply
// makes that later acquisition fail — no state is clobbered.
// Read-only deployments where the lock file cannot be created
// (ErrInstanceLockUnavailable) proceed with a warning, matching
// the server's warn-and-continue rule; a held lock never does.
func recoverPendingImportUnderCredentialsLock(configPath, credDir string) (journalRecoveryState, error) {
	if _, err := os.Lstat(ImportJournalPath(configPath)); os.IsNotExist(err) {
		if _, merr := os.Lstat(ImportJournalCommittedMarkerPath(configPath)); os.IsNotExist(merr) {
			// No journal/marker, but a crash mid-journal-write
			// can still have left a secret-bearing journal
			// temp; startup (instance lock held by the
			// caller) is when it is cleaned.
			cleanupStaleImportJournalTemps(configPath)
			return journalRecoveryState{}, nil
		}
	}
	collide, err := InstanceAndCredentialsLocksCollide(configPath, credDir)
	if err != nil {
		return journalRecoveryState{}, fmt.Errorf("checking credentials lock path for import journal recovery: %w", err)
	}
	if collide {
		// The instance lock (held by the server / set-password
		// around Load) IS the credentials lock file; acquiring
		// it again would self-contend.
		return recoverPendingImport(configPath, credDir)
	}
	lock, err := AcquireCredentialsLock(credDir)
	if err != nil {
		if errors.Is(err, ErrInstanceLockUnavailable) {
			log.Printf("WARNING: %s; running backup import journal recovery WITHOUT the credentials lock. Do not run a second server sharing this credentials directory.", errForLog(err))
			return recoverPendingImport(configPath, credDir)
		}
		return journalRecoveryState{}, fmt.Errorf("refusing backup import journal recovery without the credentials lock: %w", err)
	}
	defer lock.Release()
	return recoverPendingImport(configPath, credDir)
}

// recoverPendingImport is the startup recovery hook, called by
// loadCommon (under the credentials lock) before the config
// file is read, never for strict trial loads. No journal: no-op
// (a stale committed marker is cleaned). Committed (marker
// present, or legacy phase field): clean up the journal and any
// .bak copies the import left; a cleanup failure warns and
// serving continues, since no rollback can result. Prepared:
// validate, restore the pre-import config, token store and
// (when managed) service-account set byte-for-byte, then clean
// up; the restore is idempotent, so a crash mid-recovery simply
// re-runs it. A corrupt/invalid journal or a failed restore is
// a startup error with the journal kept — starting on a
// possibly mixed state silently would be worse than refusing to
// start with instructions.
func recoverPendingImport(configPath, expectedCredDir string) (journalRecoveryState, error) {
	// Journal-base stale temps first (see
	// cleanupStaleImportJournalTemps): recovery runs at
	// startup under the instance/credentials lock, so no live
	// import owns one.
	cleanupStaleImportJournalTemps(configPath)
	path := ImportJournalPath(configPath)
	markerPath := ImportJournalCommittedMarkerPath(configPath)
	data, err := readJournalFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if _, merr := os.Lstat(markerPath); merr == nil {
				log.Printf("WARNING: removing stale committed backup import marker %s (its journal is already gone)", pathForLog(markerPath))
				if rerr := RemoveAndSyncDir(markerPath); rerr != nil {
					log.Printf("WARNING: could not durably remove stale committed import marker %s (%s); it will be cleaned before the next import", pathForLog(markerPath), errForLog(rerr))
					return journalRecoveryState{cleanupPending: true}, nil
				}
			}
			return journalRecoveryState{}, nil
		}
		return journalRecoveryState{}, fmt.Errorf("reading backup import journal %s: %w", pathForLog(path), err)
	}
	var j ImportJournal
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return journalRecoveryState{}, fmt.Errorf("backup import journal %s is corrupt (%v); a backup import was interrupted and the previous configuration could not be restored automatically — inspect %s, restore oauth_config.json / oauth_tokens.json from their .bak copies if present, then remove the journal and restart", pathForLog(path), err, pathForLog(path))
	}
	if _, err := dec.Token(); err != io.EOF {
		return journalRecoveryState{}, fmt.Errorf("backup import journal %s has trailing data; refusing to guess — inspect it, restore from the .bak copies if present, then remove the journal and restart", pathForLog(path))
	}
	if j.Version != 1 {
		return journalRecoveryState{}, fmt.Errorf("backup import journal %s is not a recognized journal; refusing to guess — inspect it, restore from the .bak copies if present, then remove the journal and restart", pathForLog(path))
	}
	if j.Phase != ImportJournalPrepared && j.Phase != ImportJournalCommitted {
		return journalRecoveryState{}, fmt.Errorf("backup import journal %s has unknown phase %q; refusing to guess — inspect it, restore from the .bak copies if present, then remove the journal and restart", pathForLog(path), j.Phase)
	}
	// Validate BEFORE any deletion or restore: a journal that
	// does not belong to this config/credentials directory, or
	// whose snapshot names are unsafe, must not touch anything.
	if err := j.validateAgainst(configPath, expectedCredDir); err != nil {
		return journalRecoveryState{}, fmt.Errorf("backup import journal %s is invalid (%v); refusing to restore or delete anything — inspect it, restore oauth_config.json / oauth_tokens.json from their .bak copies if present, then remove the journal (and its .committed marker if present) and restart", pathForLog(path), err)
	}
	markerPresent := false
	if info, merr := os.Lstat(markerPath); merr == nil {
		if !info.Mode().IsRegular() {
			return journalRecoveryState{}, fmt.Errorf("committed import marker %s exists and is not a regular file (%s); refusing to guess the import state — inspect it, then remove the journal and marker and restart", pathForLog(markerPath), info.Mode().Type())
		}
		markerPresent = true
	} else if !os.IsNotExist(merr) {
		return journalRecoveryState{}, fmt.Errorf("checking committed import marker %s: %w", pathForLog(markerPath), merr)
	}
	if markerPresent || j.Phase == ImportJournalCommitted {
		log.Printf("WARNING: cleaning up committed backup import journal %s (import had completed before shutdown)", pathForLog(path))
		bakFailed := j.removeBakCopies()
		if markerDurable, cerr := j.clear(); cerr != nil {
			// The import is committed; a cleanup failure must
			// not brick startup or ever cause a rollback. The
			// journal/marker left behind only blocks the next
			// import (ErrImportJournalExists) until cleaned.
			// Surface it on the loaded config (health/settings)
			// instead of only the log: the journal holds
			// secrets. If the marker is not durable, a crash
			// could resurrect the prepared journal over later
			// changes, so that state blocks mutations instead.
			log.Printf("WARNING: could not fully clean committed backup import journal %s (%s); it contains secrets — remove it and its .committed marker manually", pathForLog(path), errForLog(cerr))
			if markerDurable || j.Phase == ImportJournalCommitted && markerPresent {
				return journalRecoveryState{cleanupPending: true}, nil
			}
			return journalRecoveryState{pending: true}, nil
		}
		if bakFailed {
			return journalRecoveryState{cleanupPending: true}, nil
		}
		return journalRecoveryState{}, nil
	}
	log.Printf("WARNING: interrupted backup import detected (%s); restoring the pre-import configuration, token store and service accounts", pathForLog(path))
	// Preflight the service-account restore (name collisions
	// with non-SA files) before mutating config/tokens, so an
	// unrestorable SA set cannot leave a half-restored state.
	if j.ServiceAccountsManaged {
		if err := checkServiceAccountRestore(j.CredentialsDir, j.ServiceAccounts); err != nil {
			return journalRecoveryState{}, fmt.Errorf("restoring pre-import state from %s failed (%w); journal kept for manual recovery — fix the cause and restart, or restore oauth_config.json / oauth_tokens.json from their .bak copies, remove the journal, and restart", pathForLog(path), err)
		}
	}
	if err := j.restore(); err != nil {
		return journalRecoveryState{}, fmt.Errorf("restoring pre-import state from %s failed (%w); journal kept for manual recovery — fix the cause and restart, or restore oauth_config.json / oauth_tokens.json from their .bak copies, remove the journal, and restart", pathForLog(path), err)
	}
	bakFailed := j.removeBakCopies()
	if markerPresent, cerr := j.clear(); cerr != nil {
		if markerPresent {
			// Clear made the committed marker durable before
			// failing, so no later startup can re-roll-back
			// over state changed from now on; serving is safe.
			log.Printf("WARNING: pre-import state restored but cleaning journal %s failed (%s); it contains secrets — remove it and its .committed marker manually", pathForLog(path), errForLog(cerr))
			return journalRecoveryState{cleanupPending: true}, nil
		} else {
			return journalRecoveryState{}, fmt.Errorf("pre-import state restored but removing journal %s failed and no committed marker could be made durable (%w); refusing to start because a resurrected prepared journal would roll back later changes — fix the cause and restart", pathForLog(path), cerr)
		}
	}
	log.Printf("WARNING: pre-import configuration restored; the interrupted backup import was rolled back — import again if still wanted")
	if bakFailed {
		return journalRecoveryState{cleanupPending: true}, nil
	}
	return journalRecoveryState{}, nil
}

// removeBakCopies best-effort deletes the .bak copies an import
// wrote (config, tokens, previous service accounts). They hold
// secrets and must not linger once the journal has done its job.
// Only called after validate(), so every derived path is safe.
func (j *ImportJournal) removeBakCopies() (failed bool) {
	paths := []string{j.ConfigPath + ".bak", j.TokensPath + ".bak"}
	if j.ServiceAccountsManaged {
		// Only then did the import write SA .bak copies; an
		// unmanaged import must not delete pre-existing files.
		for name := range j.ServiceAccounts {
			paths = append(paths, filepath.Join(j.CredentialsDir, name+".bak"))
		}
	}
	dirs := map[string]bool{}
	for _, p := range paths {
		dirs[filepath.Dir(p)] = true
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			log.Printf("WARNING: could not remove %s (%s); it contains secrets — remove it manually", pathForLog(p), errForLog(err))
			failed = true
		}
	}
	// Fsync every directory a removal happened in (config,
	// token store and credentials dirs may all differ), so a
	// crash cannot resurrect a secret-bearing .bak copy.
	dirs[j.CredentialsDir] = true
	for dir := range dirs {
		if err := syncDir(dir); err != nil {
			failed = true
		}
	}
	return failed
}

// restore writes the snapshot back: config first (so the keys on
// disk are the previous ones before token bytes move), then the
// token store verbatim, then the service-account set. Every
// step writes the same snapshot bytes, so re-running restore
// after a crash mid-recovery is idempotent.
func (j *ImportJournal) restore() error {
	var errs []error
	if j.ConfigExists {
		if err := writeFileAtomicSync(j.ConfigPath, j.Config); err != nil {
			errs = append(errs, fmt.Errorf("restoring config: %w", err))
		}
	} else if err := RemoveAndSyncDir(j.ConfigPath); err != nil {
		errs = append(errs, fmt.Errorf("removing imported config: %w", err))
	}
	if err := os.MkdirAll(filepath.Dir(j.TokensPath), 0o700); err != nil {
		errs = append(errs, err)
	} else if j.TokensExists {
		if err := writeFileAtomicSync(j.TokensPath, j.Tokens); err != nil {
			errs = append(errs, fmt.Errorf("restoring token store: %w", err))
		}
	} else if err := RemoveAndSyncDir(j.TokensPath); err != nil {
		errs = append(errs, fmt.Errorf("removing imported token store: %w", err))
	}
	if j.ServiceAccountsManaged {
		if err := restoreServiceAccounts(j.CredentialsDir, j.ServiceAccounts, j.ConfigPath); err != nil {
			errs = append(errs, fmt.Errorf("restoring service accounts: %w", err))
		}
	}
	return errors.Join(errs...)
}

// isServiceAccountCandidateName mirrors the pool's candidate
// criterion: folded .json suffix, never the token store.
func isServiceAccountCandidateName(name string) bool {
	folded := foldJournalFilename(name)
	return strings.HasSuffix(folded, ".json") && folded != "oauth_tokens.json"
}

// probeServiceAccountFile reports whether the regular file at
// path holds service-account JSON, reading at most 4 MiB (a real
// service-account key file is a few KiB; anything larger is not
// probed unbounded).
func probeServiceAccountFile(path string) (bool, error) {
	data, err := readFileCapped(path, 4<<20)
	if err != nil {
		if errors.Is(err, errConfigTooLarge) {
			return false, fmt.Errorf("%s is too large to be a service account file", pathForLog(path))
		}
		return false, err
	}
	var probe struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(data, &probe) == nil && probe.Type == "service_account", nil
}

// checkServiceAccountRestore preflights a snapshot restore
// without mutating anything: every snapshot name must be valid
// (validate() already checked; repeated here so restore is safe
// standalone) and must not collide — exactly or folded — with an
// existing non-service-account file or directory, which restore
// would otherwise overwrite.
func checkServiceAccountRestore(dir string, files map[string][]byte) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	// Every entry per folded name, not just one: "SA.json" and
	// "sa.json" (or NFC/NFD spellings) can coexist on a
	// case-sensitive filesystem, and keeping only the last in
	// the map would probe one and miss a non-service-account
	// folded duplicate that restore would leave shadowing the
	// restored account. All folded matches of a snapshot name
	// must be replaceable service accounts.
	byFolded := map[string][]os.DirEntry{}
	for _, entry := range entries {
		folded := foldJournalFilename(entry.Name())
		byFolded[folded] = append(byFolded[folded], entry)
	}
	for name := range files {
		for _, entry := range byFolded[foldJournalFilename(name)] {
			if entry.IsDir() {
				return fmt.Errorf("service account %q collides with an existing directory", entry.Name())
			}
			// Stat (follow): a symlinked service-account file is a
			// legitimate pre-existing shape; restore replaces the
			// link itself via rename, never its target.
			info, err := os.Stat(filepath.Join(dir, entry.Name()))
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("service account %q collides with an existing non-regular file (%s)", entry.Name(), info.Mode().Type())
			}
			isSA, err := probeServiceAccountFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				return err
			}
			if !isSA {
				return fmt.Errorf("service account %q collides with an existing file that is not a service account; refusing to overwrite it", entry.Name())
			}
		}
	}
	return nil
}

// restoreServiceAccounts replaces the credentials dir's
// service-account set with files: existing service-account JSON
// files not in the set are removed, the snapshot files are
// written atomically. Non-service-account files are never
// touched (checkServiceAccountRestore refused snapshot-name
// collisions with them before any mutation). Identification is
// the pool's criterion — folded .json suffix and
// "type":"service_account" — reimplemented here because config
// cannot import drive (drive imports config). All snapshot
// names are validated before the first deletion.
func restoreServiceAccounts(dir string, files map[string][]byte, configPath string) error {
	for name := range files {
		if err := validateServiceAccountSnapshotName(name, configPath); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkServiceAccountRestore(dir, files); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !isServiceAccountCandidateName(name) {
			continue
		}
		if _, keep := files[name]; keep {
			continue
		}
		info, ierr := os.Stat(filepath.Join(dir, name))
		if ierr != nil {
			if os.IsNotExist(ierr) {
				continue
			}
			return ierr
		}
		if !info.Mode().IsRegular() {
			continue
		}
		isSA, perr := probeServiceAccountFile(filepath.Join(dir, name))
		if perr != nil {
			return perr
		}
		if isSA {
			if err := RemoveAndSyncDir(filepath.Join(dir, name)); err != nil {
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
		if err := writeFileAtomicSync(filepath.Join(dir, name), files[name]); err != nil {
			return fmt.Errorf("writing service account %s: %w", name, err)
		}
	}
	return syncDir(dir)
}
