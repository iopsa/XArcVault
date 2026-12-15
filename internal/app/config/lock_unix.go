//go:build !windows

package config

import (
	"errors"
	"os"
	"syscall"
)

// readOnlyLockFallback: flock(2) takes an exclusive lock on a
// read-only descriptor just as well as a read-write one, so an
// existing regular lock file on a read-only filesystem (EROFS) or
// without write permission (EACCES/EPERM) is opened O_RDONLY and
// genuinely locked instead of failing startup.
const readOnlyLockFallback = true

// lockOpenExtraFlags harden opening an EXISTING lock file:
// O_NOFOLLOW refuses a symlink swapped in after the Lstat check,
// and O_NONBLOCK keeps a swapped-in FIFO from blocking the open
// (the descriptor is then rejected as non-regular). Neither flag
// affects a regular file or its flock.
const lockOpenExtraFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// tryLockFile takes a non-blocking exclusive flock. locked=false
// (with no error) means another process holds it.
func tryLockFile(f *os.File) (bool, error) {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return false, nil
	}
	return false, err
}

// isReadOnlyFSError reports whether err is a read-only-filesystem or
// permission refusal (the warn-continue lock case).
func isReadOnlyFSError(err error) bool {
	return errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.EPERM)
}

func unlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
