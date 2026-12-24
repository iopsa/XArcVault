package handlers

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"drivestash/internal/app/drive"
)

// Round 6 M3: DeleteAccount's Google revoke must not hold the
// config write lock (it stalls every writer/TOTP consume for up
// to the revoke timeout); accountGrantMu serializes reconnects
// instead. The revoke stub proves LockWrites is free mid-revoke.
func TestDeleteAccountRevokeDoesNotHoldWriteLock(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	enc := encRound6(t, cfg)
	store := fmt.Sprintf(`{"a@example.com":{"token":%q,"refresh_token":%q,"scopes":["https://www.googleapis.com/auth/drive"]}}`,
		enc("access-a"), enc("refresh-a"))
	if err := os.WriteFile(filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json"), []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	lockFree := make(chan bool, 1)
	orig := revokeOAuthTokenFn
	revokeOAuthTokenFn = func(refresh, access string) {
		done := make(chan struct{})
		go func() {
			unlock := cfg.LockWrites()
			unlock()
			close(done)
		}()
		select {
		case <-done:
			lockFree <- true
		case <-time.After(2 * time.Second):
			lockFree <- false
		}
	}
	t.Cleanup(func() { revokeOAuthTokenFn = orig })

	req := httptest.NewRequest("DELETE", "/api/storage/accounts/a@example.com", nil)
	req.SetPathValue("email", "a@example.com")
	req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
	rec := httptest.NewRecorder()
	DeleteAccount(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if !<-lockFree {
		t.Fatal("write lock held during Google revoke")
	}
}
