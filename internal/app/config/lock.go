package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ErrInstanceLocked reports that another drivestash process (the server,
// or a set-password run) already holds the advisory instance lock for
// this config file / credentials directory.
var ErrInstanceLocked = errors.New("another drivestash process is using this configuration")

// ErrInstanceLockUnavailable reports the one lock failure the server
// may warn-and-continue past (with a complete configuration, see
// CompleteForReadOnly and the README read-only deployment note): the
// lock file does not exist and its directory is read-only, so it
// cannot be created. Every other failure is fatal and does NOT wrap
// this error — in particular an EXISTING lock path that is not a
// regular file (directory, FIFO, device, symlink): continuing then
// would silently run without the lock exactly when something is
// wrong or planted, and a FIFO or /dev/null symlink would make the
// "lock" exclude nobody. An existing REGULAR lock file on a
// read-only filesystem is not unavailable either: on Unix it is
// opened O_RDONLY and flocked (flock needs no write access), so the
// lock is genuinely held; if even the read-only open fails, or the
// lock is already held, that is fatal. ErrInstanceLocked never
// continues either.
var ErrInstanceLockUnavailable = errors.New("instance lock file unavailable")

// InstanceLock is a held advisory file lock. Release it when done;
// process exit releases it too (flock semantics), so a crashed server
// never leaves a stale lock behind.
type InstanceLock struct {
	f *os.File
}

// Release unlocks and closes the lock file. The file itself is left
// in place: unlinking it would let a second process create and lock
// a fresh inode while the first still holds the unlinked one.
func (l *InstanceLock) Release() {
	if l == nil || l.f == nil {
		return
	}
	_ = unlockFile(l.f)
	_ = l.f.Close()
	l.f = nil
}

// canonicalLockPath resolves path to the file it actually refers to
// (symlinks in the final component and parents, via
// resolveConfigPath) and case-folds the base name, so every spelling
// of the same config — relative, through a symlinked directory,
// through a symlinked config file, or differing only in letter case
// on a case-insensitive filesystem — maps to ONE lock file in the
// resolved directory. (On a case-sensitive filesystem two configs
// differing only by case in one directory therefore also share a
// lock: a false contention between two installs nobody should run
// side by side anyway, in exchange for never missing the real one.
// The directory itself is not case-folded: its resolved spelling is
// the real directory on a case-sensitive filesystem, and the same
// physical directory under any spelling on an insensitive one —
// flock excludes by file identity either way, and the one place
// that must recognize two spellings as one lock, the instance/
// credentials collision check, compares file identity too; see
// lockPathsCollide.)
func canonicalLockPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("config path %q: %w", path, err)
	}
	resolved, err := resolveConfigPath(abs)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(resolved),
		strings.ToLower(filepath.Base(resolved))+".lock"), nil
}

// canonicalDir resolves a directory path (symlinks) for lock
// placement; see canonicalLockPath for the case rules.
func canonicalDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("credentials directory %q: %w", dir, err)
	}
	return resolveConfigPath(abs)
}

// lockCreateUnavailable reports whether a failed lock-file creation
// is the warn-continue case: the lock file is absent (before and
// after the attempt), its parent directory exists, and creation was
// refused as read-only/permission. A missing parent, a full disk, or
// any other error is fatal.
func lockCreateUnavailable(lockPath string, createErr error) bool {
	if !isReadOnlyFSError(createErr) {
		return false
	}
	if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
		return false // something is there (or unstatable): not absent
	}
	info, err := os.Stat(filepath.Dir(lockPath))
	return err == nil && info.IsDir()
}

// lockOpenFunc is os.OpenFile, indirected through
// acquireLockFileWith so tests can simulate a read-only filesystem
// (EROFS/EACCES/EPERM on the read-write open) even when they run as
// root, where chmod-based read-only setups do not actually refuse.
type lockOpenFunc func(name string, flag int, perm os.FileMode) (*os.File, error)

func acquireLockFile(lockPath, display string) (*InstanceLock, error) {
	return acquireLockFileWith(lockPath, display, os.OpenFile)
}

func acquireLockFileWith(lockPath, display string, open lockOpenFunc) (*InstanceLock, error) {
	var f *os.File
	// Two attempts at most: if creation loses a race with another
	// process creating the lock file, the second pass opens the
	// winner's file and flock decides. O_EXCL on creation means a
	// symlink planted in the race window is never followed.
	for attempt := 0; ; attempt++ {
		info, statErr := os.Lstat(lockPath)
		switch {
		case statErr == nil:
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("instance lock %s exists and is not a regular file (%s); refusing to run without the lock — remove it and retry", lockPath, info.Mode().Type())
			}
			var err error
			f, err = open(lockPath, os.O_RDWR|lockOpenExtraFlags, 0o600)
			if err != nil && readOnlyLockFallback && isReadOnlyFSError(err) {
				// Existing regular lock file on a read-only
				// filesystem (or without write permission):
				// flock works on a read-only descriptor, so
				// fall back to O_RDONLY and hold the real
				// lock instead of refusing to start — or
				// worse, warning and running unlocked. If
				// the read-only open also fails, or the
				// lock turns out to be held (below), it is
				// fatal, never warn-continue.
				ro, roErr := open(lockPath, os.O_RDONLY|lockOpenExtraFlags, 0)
				if roErr != nil {
					return nil, fmt.Errorf("opening existing instance lock %s read-write: %v; read-only fallback: %w; refusing to run without the lock", lockPath, err, roErr)
				}
				f, err = ro, nil
			}
			if err != nil {
				return nil, fmt.Errorf("opening existing instance lock %s: %w; refusing to run without the lock", lockPath, err)
			}
			// Re-check through the descriptor: the path could
			// have been swapped between Lstat and open (the
			// Unix flags refuse symlinks and never block on
			// a FIFO, so this stat is always reachable).
			if info, serr := f.Stat(); serr != nil || !info.Mode().IsRegular() {
				_ = f.Close()
				if serr != nil {
					return nil, fmt.Errorf("checking existing instance lock %s: %w; refusing to run without the lock", lockPath, serr)
				}
				return nil, fmt.Errorf("instance lock %s exists and is not a regular file (%s); refusing to run without the lock — remove it and retry", lockPath, info.Mode().Type())
			}
		case os.IsNotExist(statErr):
			var err error
			f, err = open(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
			if err != nil {
				if errors.Is(err, fs.ErrExist) && attempt == 0 {
					continue
				}
				if lockCreateUnavailable(lockPath, err) {
					return nil, fmt.Errorf("%w: creating instance lock %s in a read-only directory: %v", ErrInstanceLockUnavailable, lockPath, err)
				}
				return nil, fmt.Errorf("creating instance lock %s: %w", lockPath, err)
			}
		default:
			return nil, fmt.Errorf("checking instance lock %s: %w", lockPath, statErr)
		}
		break
	}
	locked, err := tryLockFile(f)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("locking %s: %w", lockPath, err)
	}
	if !locked {
		_ = f.Close()
		return nil, fmt.Errorf("%w (%s): stop the server first, then retry", ErrInstanceLocked, display)
	}
	return &InstanceLock{f: f}, nil
}

// AcquireInstanceLock takes the advisory lock for cfgPath
// (canonical cfgPath + ".lock"), non-blocking. The server holds it
// for its whole lifetime and set-password holds it for its run, so
// the two can never interleave config writes: set-password against a
// running server fails immediately with "stop the server first"
// instead of writing a password/session-version the server then
// overwrites from memory (or vice versa). A second server on the
// same config fails the same way instead of two processes fighting
// over one state dir.
//
// The lock is advisory: it only excludes other drivestash processes.
// Manual edits are caught separately by persistLocked's
// external-change fingerprint.
func AcquireInstanceLock(cfgPath string) (*InstanceLock, error) {
	lockPath, err := canonicalLockPath(cfgPath)
	if err != nil {
		return nil, err
	}
	return acquireLockFile(lockPath, cfgPath)
}

// AcquireCredentialsLock takes the advisory lock for a credentials
// directory ("<dir>/.drivestash.lock", canonical + case-folded like
// the config lock). Two servers with different config files but a
// SHARED credentials directory (same CREDENTIALS_DIR) would
// otherwise both pass the per-config lock and then interleave
// oauth_tokens.json / service-account writes; the second one fails
// here instead. The directory is created if missing (the pool
// expects to write tokens there anyway).
// credentialsLockPath is the canonical lock file for a credentials
// directory (see AcquireCredentialsLock), without creating anything.
func credentialsLockPath(dir string) (string, error) {
	resolved, err := canonicalDir(dir)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolved, ".drivestash.lock"), nil
}

// InstanceAndCredentialsLocksCollide reports whether the config
// instance lock and the credentials-directory lock are the same
// file. That happens when the config file is named ".drivestash"
// (any letter case) inside the credentials directory: its instance
// lock is "<credentials>/.drivestash.lock", which is also the
// credentials lock. Acquiring both would make the server contend
// with itself — flock conflicts even within one process — and
// refuse to start with a misleading "another process" error.
// Callers that already hold the instance lock must therefore skip
// the credentials lock when this reports true: the one held lock
// file excludes other servers and set-password runs exactly as
// the pair would (a second server sharing the credentials dir
// still fails on the credentials lock path, and set-password on
// the config lock path — the same file).
func InstanceAndCredentialsLocksCollide(cfgPath, credDir string) (bool, error) {
	instancePath, err := canonicalLockPath(cfgPath)
	if err != nil {
		return false, err
	}
	credPath, err := credentialsLockPath(credDir)
	if err != nil {
		return false, err
	}
	return lockPathsCollide(instancePath, credPath)
}

// lockPathsCollide decides whether two canonical lock paths name
// the same file. Exact string equality is not enough: canonical
// paths resolve symlinks and case-fold the config base name, but
// the DIRECTORY spelling is preserved, so on a case-insensitive
// filesystem (default APFS, NTFS) a config at
// "/Data/Credentials/.drivestash" with CREDENTIALS_DIR
// "/data/credentials" — or the same directory spelled with a
// different Unicode normalization, which APFS also treats as one
// directory — produces two different strings for one lock file,
// and the server would self-contend and refuse to start. The
// filesystem itself is therefore asked: if both lock files exist
// and are the same file (os.SameFile — also covers hard links),
// they collide; otherwise, if the lock base names match folded
// and the parent directories are the same file, they collide
// even before either lock file is created. On a case-sensitive
// filesystem (Linux) case/normalization-variant directories are
// genuinely different directories with different identities, so
// this reports false exactly as string comparison did. A missing
// lock file or parent directory is not an error — nothing exists
// yet that could be the same file — while a stat failure for any
// other reason is reported rather than guessed past.
func lockPathsCollide(instancePath, credPath string) (bool, error) {
	if instancePath == credPath {
		return true, nil
	}
	instanceInfo, instanceErr := os.Stat(instancePath)
	credInfo, credErr := os.Stat(credPath)
	if instanceErr == nil && credErr == nil && os.SameFile(instanceInfo, credInfo) {
		return true, nil
	}
	if !strings.EqualFold(filepath.Base(instancePath), filepath.Base(credPath)) {
		return false, nil
	}
	instanceDir, instanceDirErr := os.Stat(filepath.Dir(instancePath))
	credDir, credDirErr := os.Stat(filepath.Dir(credPath))
	if instanceDirErr != nil || credDirErr != nil {
		if (instanceDirErr == nil || os.IsNotExist(instanceDirErr)) &&
			(credDirErr == nil || os.IsNotExist(credDirErr)) {
			return false, nil
		}
		if instanceDirErr != nil {
			return false, fmt.Errorf("checking instance lock directory %s: %w", filepath.Dir(instancePath), instanceDirErr)
		}
		return false, fmt.Errorf("checking credentials lock directory %s: %w", filepath.Dir(credPath), credDirErr)
	}
	return os.SameFile(instanceDir, credDir), nil
}

func AcquireCredentialsLock(dir string) (*InstanceLock, error) {
	if dir == "" {
		return nil, fmt.Errorf("empty credentials directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		// A read-only deployment has the directory already; let
		// acquireLockFile classify absent-lock + read-only-dir.
		// Anything else (missing parent under a read-only tree, a
		// file in the way) is fatal.
		if info, serr := os.Stat(dir); serr != nil || !info.IsDir() {
			return nil, fmt.Errorf("creating credentials directory %s: %w", dir, err)
		}
	}
	lockPath, err := credentialsLockPath(dir)
	if err != nil {
		return nil, err
	}
	return acquireLockFile(lockPath, dir)
}
