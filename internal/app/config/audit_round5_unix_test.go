//go:build !windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Round 5 #1: an EXISTING regular lock file on a read-only
// filesystem falls back to O_RDONLY + flock (held for real), for
// EROFS/EACCES/EPERM alike. Synthetic open errors because tests may
// run as root, where a chmod read-only file/dir does not actually
// refuse a read-write open; the read-only open itself is delegated
// to the real filesystem so the flock is genuinely taken.
func TestInstanceLockReadOnlyFallback(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EROFS, syscall.EACCES, syscall.EPERM} {
		t.Run(errno.Error(), func(t *testing.T) {
			dir := t.TempDir()
			lockPath := filepath.Join(dir, "oauth_config.json.lock")
			if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			roOpens := 0
			open := func(name string, flag int, perm os.FileMode) (*os.File, error) {
				if flag&syscall.O_ACCMODE == syscall.O_RDWR {
					return nil, &os.PathError{Op: "open", Path: name, Err: errno}
				}
				roOpens++
				return os.OpenFile(name, flag, perm)
			}
			lock, err := acquireLockFileWith(lockPath, "oauth_config.json", open)
			if err != nil {
				t.Fatalf("read-only fallback acquire = %v, want held lock", err)
			}
			if roOpens != 1 {
				t.Fatalf("read-only opens = %d, want exactly 1 fallback", roOpens)
			}
			// The flock is really held through the read-only
			// descriptor: a normal second acquire collides.
			if _, err := acquireLockFile(lockPath, "oauth_config.json"); !errors.Is(err, ErrInstanceLocked) {
				t.Fatalf("second acquire = %v, want ErrInstanceLocked", err)
			}
			lock.Release()
			again, err := acquireLockFile(lockPath, "oauth_config.json")
			if err != nil {
				t.Fatalf("acquire after release = %v", err)
			}
			again.Release()
		})
	}
}

// Round 5 #1: the fallback never warn-continues. If the read-only
// open also fails, or the lock is already held, it is fatal (and
// never ErrInstanceLockUnavailable). A non-read-only open error
// does not attempt the fallback at all.
func TestInstanceLockReadOnlyFallbackFatalCases(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "oauth_config.json.lock")
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// Read-only open fails too: fatal, wrapping the fallback error.
	open := func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if flag&syscall.O_ACCMODE == syscall.O_RDWR {
			return nil, &os.PathError{Op: "open", Path: name, Err: syscall.EROFS}
		}
		return nil, &os.PathError{Op: "open", Path: name, Err: syscall.EACCES}
	}
	if _, err := acquireLockFileWith(lockPath, "oauth_config.json", open); err == nil ||
		errors.Is(err, ErrInstanceLockUnavailable) || errors.Is(err, ErrInstanceLocked) ||
		!errors.Is(err, syscall.EACCES) {
		t.Fatalf("both opens failing = %v, want fatal wrapping EACCES", err)
	}

	// Already held: the fallback descriptor collides like any
	// other, fatal ErrInstanceLocked, not unavailable.
	held, err := acquireLockFile(lockPath, "oauth_config.json")
	if err != nil {
		t.Fatal(err)
	}
	open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if flag&syscall.O_ACCMODE == syscall.O_RDWR {
			return nil, &os.PathError{Op: "open", Path: name, Err: syscall.EROFS}
		}
		return os.OpenFile(name, flag, perm)
	}
	if _, err := acquireLockFileWith(lockPath, "oauth_config.json", open); !errors.Is(err, ErrInstanceLocked) ||
		errors.Is(err, ErrInstanceLockUnavailable) {
		t.Fatalf("fallback against held lock = %v, want ErrInstanceLocked", err)
	}
	held.Release()

	// Non-read-only error (ENOSPC): no fallback attempt, fatal.
	roOpens := 0
	open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if flag&syscall.O_ACCMODE == syscall.O_RDWR {
			return nil, &os.PathError{Op: "open", Path: name, Err: syscall.ENOSPC}
		}
		roOpens++
		return os.OpenFile(name, flag, perm)
	}
	if _, err := acquireLockFileWith(lockPath, "oauth_config.json", open); err == nil ||
		errors.Is(err, ErrInstanceLockUnavailable) || roOpens != 0 {
		t.Fatalf("ENOSPC open = %v (roOpens=%d), want fatal without fallback", err, roOpens)
	}
}
