//go:build !windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Round 4 #3: an existing FIFO at the lock path is fatal and must
// not block (opening a FIFO for RDWR would hang / exclude nobody).
func TestInstanceLockFIFOFatal(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "oauth_config.json.lock")
	if err := syscall.Mkfifo(lockPath, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := AcquireInstanceLock(filepath.Join(dir, "oauth_config.json"))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || errors.Is(err, ErrInstanceLockUnavailable) {
			t.Fatalf("FIFO lock = %v, want fatal non-unavailable", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FIFO lock blocked (opened the FIFO)")
	}
	_ = os.Remove(lockPath)
}

// Round 4 #3 classification: absent lock + permission refusal +
// existing directory is the only warn-continue case. (Direct helper
// checks because tests may run as root, where a chmod read-only
// directory does not actually refuse creation.)
func TestLockCreateUnavailableClassification(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "oauth_config.json.lock")
	permErr := &os.PathError{Op: "open", Path: lockPath, Err: syscall.EACCES}
	if !lockCreateUnavailable(lockPath, permErr) {
		t.Fatal("absent lock + EACCES + existing dir: want unavailable")
	}
	rofsErr := &os.PathError{Op: "open", Path: lockPath, Err: syscall.EROFS}
	if !lockCreateUnavailable(lockPath, rofsErr) {
		t.Fatal("absent lock + EROFS + existing dir: want unavailable")
	}
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if lockCreateUnavailable(lockPath, permErr) {
		t.Fatal("existing lock + EACCES: must not be unavailable")
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	nospcErr := &os.PathError{Op: "open", Path: lockPath, Err: syscall.ENOSPC}
	if lockCreateUnavailable(lockPath, nospcErr) {
		t.Fatal("absent lock + ENOSPC: must not be unavailable")
	}
	missing := filepath.Join(dir, "nope", "oauth_config.json.lock")
	if lockCreateUnavailable(missing, permErr) {
		t.Fatal("absent lock + missing parent: must not be unavailable")
	}
}
