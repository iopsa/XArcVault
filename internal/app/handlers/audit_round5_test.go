package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"drivestash/internal/app/drive"
)

// Round 5 #3: DeleteAccount fails closed (500, staged service
// account restored, OAuth grant kept and not revoked) when a .json
// candidate in the credentials directory cannot be read — it might
// be the same-email service account, and deleting only the grant
// would report success while access remains pooled.
func TestDeleteAccountUnreadableCandidateFailsClosed(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// Matching service account sorts before the unreadable
	// candidate, so it is staged first and must be restored.
	saPath := filepath.Join(cfg.CredentialsDir(), "aaa-sa.json")
	sa := `{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----","client_email":"a@example.com"}`
	if err := os.WriteFile(saPath, []byte(sa), 0o600); err != nil {
		t.Fatal(err)
	}
	// Unreadable .json candidate that also fails as root: a
	// symlink to a directory (ReadFile -> EISDIR). Skipped where
	// symlinks are unavailable; the injected-reader test below
	// covers the same path deterministically.
	targetDir := filepath.Join(cfg.CredentialsDir(), "target-dir")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetDir, filepath.Join(cfg.CredentialsDir(), "zzz.json")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	if err := os.WriteFile(tokensPath,
		[]byte(`{"a@example.com":{"refresh_token":"r","scopes":["https://www.googleapis.com/auth/drive"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var revoked atomic.Int32
	orig := revokeOAuthTokenFn
	revokeOAuthTokenFn = func(refresh, access string) { revoked.Add(1) }
	defer func() { revokeOAuthTokenFn = orig }()

	req := stepUpReq("DELETE", "/api/storage/accounts/a@example.com", "")
	req.SetPathValue("email", "a@example.com")
	rec := httptest.NewRecorder()
	DeleteAccount(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("delete with unreadable candidate: got %d (%s), want 500", rec.Code, rec.Body.String())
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
	if revoked.Load() != 0 {
		t.Fatal("grant revoked despite failed deletion")
	}
}

// Round 5 #3 (scan level, deterministic as root): a credentials
// directory that cannot be read for a non-NotExist reason, or a
// .json candidate that cannot be read, errors with staged files
// restored; a simply-absent directory stages nothing, no error.
func TestStageServiceAccountsForDeleteFailsClosed(t *testing.T) {
	dir := t.TempDir()
	saPath := filepath.Join(dir, "aaa-sa.json")
	sa := `{"type":"service_account","client_email":"a@example.com"}`
	if err := os.WriteFile(saPath, []byte(sa), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "zzz.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Unreadable credentials directory (non-NotExist): error.
	staged, err := stageServiceAccountsForDeleteWith(dir, "a@example.com",
		func(string) ([]os.DirEntry, error) {
			return nil, &os.PathError{Op: "open", Path: dir, Err: syscall.EACCES}
		}, os.ReadFile)
	if err == nil || !errors.Is(err, syscall.EACCES) || staged != nil {
		t.Fatalf("unreadable dir: staged=%v err=%v, want nil + EACCES", staged, err)
	}

	// Absent credentials directory: no staging, no error.
	staged, err = stageServiceAccountsForDeleteWith(dir, "a@example.com",
		func(string) ([]os.DirEntry, error) {
			return nil, &os.PathError{Op: "open", Path: dir, Err: syscall.ENOENT}
		}, os.ReadFile)
	if err != nil || staged != nil {
		t.Fatalf("absent dir: staged=%v err=%v, want nil + nil", staged, err)
	}

	// Unreadable .json candidate after a matching service account
	// was staged: error, and the staged file is restored.
	staged, err = stageServiceAccountsForDeleteWith(dir, "a@example.com", os.ReadDir,
		func(path string) ([]byte, error) {
			if filepath.Base(path) == "zzz.json" {
				return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EACCES}
			}
			return os.ReadFile(path)
		})
	if err == nil || !errors.Is(err, syscall.EACCES) || staged != nil {
		t.Fatalf("unreadable candidate: staged=%v err=%v, want nil + EACCES", staged, err)
	}
	if data, rerr := os.ReadFile(saPath); rerr != nil || string(data) != sa {
		t.Fatalf("staged service account not restored: %v %q", rerr, data)
	}
	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatal(rerr)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".sa-delete-") {
			t.Fatalf("staged temp left behind: %s", e.Name())
		}
	}

	// Sanity: with everything readable the matching service
	// account stages (and restores) normally.
	staged, err = stageServiceAccountsForDelete(dir, "a@example.com")
	if err != nil || len(staged) != 1 {
		t.Fatalf("readable scan: staged=%v err=%v, want 1 + nil", staged, err)
	}
	restoreStagedServiceAccounts(staged)
	if _, err := os.Stat(saPath); err != nil {
		t.Fatalf("service account missing after restore: %v", err)
	}
}

// Round 5 #4: the OAuth success page postMessages the opener with
// target origin "*" (the panel may live on any host under the app
// domain; an empty target silently drops the message). The failure
// page sends no message at all.
func TestOAuthSuccessPostMessageTargetStar(t *testing.T) {
	rec := httptest.NewRecorder()
	renderOauthPage(rec, true, "")
	body := rec.Body.String()
	want := `window.opener.postMessage({ type: 'archive-oauth-complete' }, '*')`
	if !strings.Contains(body, want) {
		t.Fatalf("success page missing %q:\n%s", want, body)
	}
	if strings.Contains(body, "}, '');") {
		t.Fatalf("success page still uses an empty postMessage target:\n%s", body)
	}

	rec = httptest.NewRecorder()
	renderOauthPage(rec, false, "boom")
	if strings.Contains(rec.Body.String(), "postMessage") {
		t.Fatalf("failure page must not postMessage:\n%s", rec.Body.String())
	}
}
