//go:build !windows

package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"drivestash/internal/app/drive"
)

// Round 6 #2: a FIFO .json candidate fails account deletion closed
// (500, staged service account restored, OAuth grant kept and not
// revoked) instead of blocking the delete forever; likewise the
// backup snapshot errors on FIFO and /dev/zero candidates instead
// of blocking or reading without bound.
func TestDeleteAndBackupFailClosedOnFIFOCandidate(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	saPath := filepath.Join(cfg.CredentialsDir(), "aaa-sa.json")
	sa := `{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----","client_email":"a@example.com"}`
	if err := os.WriteFile(saPath, []byte(sa), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(cfg.CredentialsDir(), "zzz.json"), 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	enc := encRound6(t, cfg)
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	store := fmt.Sprintf(`{"a@example.com":{"refresh_token":%q,"scopes":["https://www.googleapis.com/auth/drive"]}}`, enc("refresh-a"))
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}

	// Run the handler with a timeout: a regression to a plain
	// ReadFile would block on the FIFO forever.
	type outcome struct {
		rec     *httptest.ResponseRecorder
		revoked func() []string
	}
	done := make(chan outcome, 1)
	go func() {
		rec, revoked := deleteRound6(t, cfg, pool)
		done <- outcome{rec, revoked}
	}()
	var out outcome
	select {
	case out = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("DeleteAccount blocked >10s on FIFO candidate")
	}
	if out.rec.Code != http.StatusInternalServerError {
		t.Fatalf("delete with FIFO candidate: got %d (%s), want 500", out.rec.Code, out.rec.Body.String())
	}
	if data, err := os.ReadFile(saPath); err != nil || string(data) != sa {
		t.Fatalf("staged service account not restored: %v %q", err, data)
	}
	if entries, err := os.ReadDir(cfg.CredentialsDir()); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".sa-delete-") {
				t.Fatalf("staged temp left behind: %s", e.Name())
			}
		}
	}
	data, err := os.ReadFile(tokensPath)
	if err != nil || !strings.Contains(string(data), "a@example.com") {
		t.Fatalf("OAuth grant not kept: %v %s", err, data)
	}
	if got := out.revoked(); len(got) != 0 {
		t.Fatalf("grant revoked despite failed deletion: %v", got)
	}

	// Backup snapshot over the same directory errors (FIFO), and
	// over a /dev/zero symlink errors instead of reading forever.
	backupDone := make(chan error, 1)
	go func() {
		_, _, err := readServiceAccounts(cfg.CredentialsDir())
		backupDone <- err
	}()
	select {
	case err := <-backupDone:
		if err == nil {
			t.Fatal("readServiceAccounts over FIFO candidate succeeded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("readServiceAccounts blocked >10s on FIFO candidate")
	}

	zeroDir := t.TempDir()
	if err := os.Symlink("/dev/zero", filepath.Join(zeroDir, "zero.json")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	zeroDone := make(chan error, 1)
	go func() {
		_, _, err := readServiceAccounts(zeroDir)
		zeroDone <- err
	}()
	select {
	case err := <-zeroDone:
		if err == nil {
			t.Fatal("readServiceAccounts over /dev/zero candidate succeeded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("readServiceAccounts blocked >10s on /dev/zero candidate")
	}
}
