//go:build windows

package config

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

// LockFileEx / UnlockFileEx via kernel32, mirroring the flock
// semantics of lock_unix.go: exclusive, non-blocking, released on
// process exit.
var (
	kernel32       = syscall.NewLazyDLL("kernel32.dll")
	lockFileEx     = kernel32.NewProc("LockFileEx")
	unlockFileEx   = kernel32.NewProc("UnlockFileEx")
	errLockHeldWin = syscall.Errno(33) // ERROR_LOCK_VIOLATION
)

// readOnlyLockFallback stays off on Windows: LockFileEx byte-range
// locks require write access to the file, so an existing lock file
// that cannot be opened read-write keeps the fatal behavior (only
// an ABSENT lock in a read-only directory is warn-continue).
const readOnlyLockFallback = false

// lockOpenExtraFlags: no O_NOFOLLOW/O_NONBLOCK equivalents are
// needed; the descriptor stat in acquireLockFileWith still rejects
// a non-regular file swapped in after the Lstat check.
const lockOpenExtraFlags = 0

const (
	lockfileExclusiveLock   = 0x00000002
	lockfileFailImmediately = 0x00000001
)

type overlapped struct {
	Internal     uintptr
	InternalHigh uintptr
	Offset       uint32
	OffsetHigh   uint32
	HEvent       uintptr
}

// tryLockFile takes a non-blocking exclusive byte-range lock over
// the whole lock file. locked=false (with no error) means another
// process holds it.
func tryLockFile(f *os.File) (bool, error) {
	var ov overlapped
	r, _, callErr := lockFileEx.Call(
		f.Fd(),
		uintptr(lockfileExclusiveLock|lockfileFailImmediately),
		0,
		0xffffffff,
		0xffffffff,
		uintptr(unsafe.Pointer(&ov)),
	)
	if r != 0 {
		return true, nil
	}
	if errors.Is(callErr, errLockHeldWin) {
		return false, nil
	}
	return false, callErr
}

// isReadOnlyFSError reports whether err is a write-protect or
// access-denied refusal (the warn-continue lock case).
func isReadOnlyFSError(err error) bool {
	return errors.Is(err, syscall.Errno(19)) || // ERROR_WRITE_PROTECT
		errors.Is(err, syscall.Errno(5)) // ERROR_ACCESS_DENIED
}

func unlockFile(f *os.File) error {
	var ov overlapped
	r, _, callErr := unlockFileEx.Call(
		f.Fd(),
		0,
		0xffffffff,
		0xffffffff,
		uintptr(unsafe.Pointer(&ov)),
	)
	if r == 0 {
		return callErr
	}
	return nil
}
