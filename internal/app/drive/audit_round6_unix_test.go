//go:build !windows

package drive

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// readCandidateWithTimeout fails the test instead of hanging the
// suite if the reader ever blocks on a FIFO/device again.
func readCandidateWithTimeout(t *testing.T, path string) ([]byte, error) {
	t.Helper()
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		data, err := ReadServiceAccountCandidate(path)
		done <- result{data, err}
	}()
	select {
	case r := <-done:
		return r.data, r.err
	case <-time.After(5 * time.Second):
		t.Fatalf("ReadServiceAccountCandidate(%s) blocked >5s", path)
		return nil, nil
	}
}

// Round 6 #2: a FIFO candidate (no writer) and a symlink to
// /dev/zero are refused promptly as non-regular files; a symlink to
// a regular file still reads.
func TestReadServiceAccountCandidateFIFOAndDevice(t *testing.T) {
	dir := t.TempDir()

	fifo := filepath.Join(dir, "fifo.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	if _, err := readCandidateWithTimeout(t, fifo); err == nil {
		t.Fatal("FIFO candidate read without error")
	}

	devZero := filepath.Join(dir, "zero.json")
	if err := os.Symlink("/dev/zero", devZero); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := readCandidateWithTimeout(t, devZero); err == nil {
		t.Fatal("/dev/zero candidate read without error")
	}

	real := filepath.Join(dir, "real.json")
	if err := os.WriteFile(real, []byte(`{"type":"service_account"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	data, err := readCandidateWithTimeout(t, link)
	if err != nil || string(data) != `{"type":"service_account"}` {
		t.Fatalf("symlink-to-regular candidate = %q, %v", data, err)
	}
}

// Round 6 #2: pool load skips a FIFO candidate instead of blocking
// forever; real accounts still pool.
func TestPoolLoadSkipsFIFOCandidate(t *testing.T) {
	p, tokensPath := ownPool(t)
	creds := filepath.Dir(tokensPath)
	if err := syscall.Mkfifo(filepath.Join(creds, "fifo.json"), 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(creds, "zero.json")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	store := `{"a@example.com":{"refresh_token":"r","scopes":["https://www.googleapis.com/auth/drive"]}}`
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- p.Load(context.Background()) }()
	select {
	case err := <-done:
		// Round-5: skipped candidates surface as degraded;
		// the snapshot still installs without blocking.
		if !errors.Is(err, ErrPoolLoadDegraded) {
			t.Fatalf("Load err = %v, want ErrPoolLoadDegraded", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("pool Load blocked >10s on FIFO/device candidate")
	}
	if p.ClientByEmail("a@example.com") == nil || p.Size() != 1 {
		t.Fatalf("pool = %v, want only a@example.com", p.Emails())
	}
}
