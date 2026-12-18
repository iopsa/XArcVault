package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Backup-import crash journal. A backup import replaces three
// things that cannot be renamed atomically together —
// oauth_config.json, credentials/oauth_tokens.json and the
// service-account files — so before mutating any of them the
// importer writes this journal (0600, fsynced, next to the
// config) holding the exact pre-import bytes of all three.
// Phases:
//
//   - "prepared": written before the first mutation. If the
//     process dies (crash, kill, power loss) anywhere before the
//     import verifies, the next startup (loadCommon, i.e. Load /
//     LoadRecovery) restores the pre-import snapshot from the
//     journal and removes it, instead of starting on a mix of
//     old config + restored tokens (or vice versa) that may be
//     undecryptable or resurrect revoked sessions.
//   - "committed": rewritten after the import fully verified,
//     before the journal/.bak cleanup. Startup recovery then
//     only cleans up; it never rolls back an import the operator
//     was told succeeded.
//
// The journal contains the same secrets as the config/token
// store, so it is 0600 and deleted on success, on in-process
// rollback, and by startup recovery. It is a crash net, not a
// retained backup. In-process rollback on error still happens
// first (handlers/backup.go); the journal only covers the
// process dying before rollback could run.

const (
	ImportJournalPrepared  = "prepared"
	ImportJournalCommitted = "committed"
)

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

// WriteImportJournal atomically writes the journal in "prepared"
// phase (temp file + fsync + rename + directory fsync, 0600).
// The importer must call it before the first mutation and abort
// the import if it fails.
func WriteImportJournal(j *ImportJournal) error {
	j.Version = 1
	j.Phase = ImportJournalPrepared
	return j.write()
}

// MarkCommitted rewrites the journal in "committed" phase after
// the import verified. Only after this may the importer delete
// the journal/.bak copies and report success.
func (j *ImportJournal) MarkCommitted() error {
	j.Phase = ImportJournalCommitted
	return j.write()
}

func (j *ImportJournal) write() error {
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return writeFileAtomicSync(ImportJournalPath(j.ConfigPath), append(data, '\n'))
}

// Clear removes the journal (after commit, or after a successful
// in-process rollback) and fsyncs the directory.
func (j *ImportJournal) Clear() error {
	if err := os.Remove(ImportJournalPath(j.ConfigPath)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return syncDir(filepath.Dir(j.ConfigPath))
}

// RecoverPendingImport is the startup recovery hook, called by
// loadCommon before the config file is read (never for strict
// trial loads). No journal: no-op. "committed": clean up the
// journal and any .bak copies the import left. "prepared":
// restore the pre-import config, token store and (when managed)
// service-account set byte-for-byte, then clean up. A corrupt
// journal or a failed restore is a startup error with the
// journal kept — starting on a possibly mixed state silently
// would be worse than refusing to start with instructions.
func RecoverPendingImport(configPath string) error {
	path := ImportJournalPath(configPath)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("reading backup import journal %s: %w", path, err)
	}
	var j ImportJournal
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return fmt.Errorf("backup import journal %s is corrupt (%v); a backup import was interrupted and the previous configuration could not be restored automatically — inspect %s, restore oauth_config.json / oauth_tokens.json from their .bak copies if present, then remove the journal and restart", path, err, path)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("backup import journal %s has trailing data; refusing to guess — inspect it, restore from the .bak copies if present, then remove the journal and restart", path)
	}
	if j.Version != 1 || j.ConfigPath == "" || j.TokensPath == "" {
		return fmt.Errorf("backup import journal %s is not a recognized journal; refusing to guess — inspect it, restore from the .bak copies if present, then remove the journal and restart", path)
	}
	switch j.Phase {
	case ImportJournalCommitted:
		log.Printf("WARNING: cleaning up committed backup import journal %s (import had completed before shutdown)", path)
		j.removeBakCopies()
		return j.Clear()
	case ImportJournalPrepared:
		log.Printf("WARNING: interrupted backup import detected (%s); restoring the pre-import configuration, token store and service accounts", path)
		if err := j.restore(); err != nil {
			return fmt.Errorf("restoring pre-import state from %s failed (%w); journal kept for manual recovery — fix the cause and restart, or restore oauth_config.json / oauth_tokens.json from their .bak copies, remove the journal, and restart", path, err)
		}
		j.removeBakCopies()
		if err := j.Clear(); err != nil {
			return fmt.Errorf("pre-import state restored but removing journal %s failed: %w", path, err)
		}
		log.Printf("WARNING: pre-import configuration restored; the interrupted backup import was rolled back — import again if still wanted")
		return nil
	default:
		return fmt.Errorf("backup import journal %s has unknown phase %q; refusing to guess — inspect it, restore from the .bak copies if present, then remove the journal and restart", path, j.Phase)
	}
}

// removeBakCopies best-effort deletes the .bak copies an import
// wrote (config, tokens, previous service accounts). They hold
// secrets and must not linger once the journal has done its job.
func (j *ImportJournal) removeBakCopies() {
	paths := []string{j.ConfigPath + ".bak", j.TokensPath + ".bak"}
	if j.ServiceAccountsManaged {
		// Only then did the import write SA .bak copies; an
		// unmanaged import must not delete pre-existing files.
		for name := range j.ServiceAccounts {
			paths = append(paths, filepath.Join(j.CredentialsDir, name+".bak"))
		}
	}
	for _, p := range paths {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			log.Printf("WARNING: could not remove %s (%v); it contains secrets — remove it manually", p, err)
		}
	}
}

// restore writes the snapshot back: config first (so the keys on
// disk are the previous ones before token bytes move), then the
// token store verbatim, then the service-account set.
func (j *ImportJournal) restore() error {
	var errs []error
	if j.ConfigExists {
		if err := writeFileAtomicSync(j.ConfigPath, j.Config); err != nil {
			errs = append(errs, fmt.Errorf("restoring config: %w", err))
		}
	} else if err := os.Remove(j.ConfigPath); err != nil && !os.IsNotExist(err) {
		errs = append(errs, fmt.Errorf("removing imported config: %w", err))
	}
	if err := os.MkdirAll(filepath.Dir(j.TokensPath), 0o700); err != nil {
		errs = append(errs, err)
	} else if j.TokensExists {
		if err := writeFileAtomicSync(j.TokensPath, j.Tokens); err != nil {
			errs = append(errs, fmt.Errorf("restoring token store: %w", err))
		}
	} else if err := os.Remove(j.TokensPath); err != nil && !os.IsNotExist(err) {
		errs = append(errs, fmt.Errorf("removing imported token store: %w", err))
	}
	if j.ServiceAccountsManaged {
		if err := restoreServiceAccounts(j.CredentialsDir, j.ServiceAccounts); err != nil {
			errs = append(errs, fmt.Errorf("restoring service accounts: %w", err))
		}
	}
	return errors.Join(errs...)
}

// restoreServiceAccounts replaces the credentials dir's
// service-account set with files: existing service-account JSON
// files not in the set are removed, the snapshot files are
// written atomically. Non-service-account files are never
// touched (the import preflight already refused name collisions
// with them, so no snapshot name can be one). Identification is
// the pool's criterion — .json suffix (any case) and
// "type":"service_account" — reimplemented here because config
// cannot import drive (drive imports config).
func restoreServiceAccounts(dir string, files map[string][]byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(name), ".json") ||
			strings.EqualFold(name, "oauth_tokens.json") {
			continue
		}
		if _, keep := files[name]; keep {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(dir, name))
		if rerr != nil {
			return rerr
		}
		var probe struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(data, &probe) == nil && probe.Type == "service_account" {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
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
		if name != filepath.Base(name) {
			return fmt.Errorf("journal service account filename %q is invalid", name)
		}
		if err := writeFileAtomicSync(filepath.Join(dir, name), files[name]); err != nil {
			return fmt.Errorf("writing service account %s: %w", name, err)
		}
	}
	return syncDir(dir)
}
