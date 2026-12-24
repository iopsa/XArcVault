package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"drivestash/internal/app/drive"
)

// Round-3 M1/M2: a no-change OAuth credential re-save after a
// failed pool reload retries the reload (dirty flag), and the
// response names accounts still bound to the old client ID.
func TestOAuthCredentialsResaveRetriesDirtyReload(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplyOAuthCredentials("cfg.apps.googleusercontent.com", "cfg-secret", "https://example.com/cb"); err != nil {
		t.Fatal(err)
	}
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	// Corrupt store: reload fails, pool dirty.
	if err := os.WriteFile(tokensPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pool.Load(context.Background()); err == nil {
		t.Fatal("load of corrupt store succeeded")
	}
	if !pool.ReloadDirty() {
		t.Fatal("pool not dirty after failed load")
	}
	// Operator fixes the store; it holds an old-client account.
	if err := os.WriteFile(tokensPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pool.MutateTokens(func(data map[string]drive.TokenRecord) error {
		data["old@example.com"] = drive.TokenRecord{
			RefreshToken: "r", ClientID: "old.apps.googleusercontent.com", ClientSecret: "old-secret",
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// No-change re-save (same ID, empty secret keeps stored, same
	// redirect) with step-up: must retry the reload.
	body := `{"client_id":"cfg.apps.googleusercontent.com","client_secret":"","redirect_uri":"https://example.com/cb","step_up_password":"` + testAdminPassword + `"}`
	req := httptest.NewRequest("POST", "/api/admin/oauth/credentials", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	UpdateOAuthCredentials(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		PoolReloadFailed          bool     `json:"pool_reload_failed"`
		ReconnectRequiredAccounts []string `json:"reconnect_required_accounts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.PoolReloadFailed {
		t.Fatal("reload still reported failed after resave retry")
	}
	if pool.ReloadDirty() {
		t.Fatal("pool still dirty after resave retry")
	}
	if pool.Size() != 1 {
		t.Fatalf("pool size = %d, want 1 (reload did not run)", pool.Size())
	}
	if len(resp.ReconnectRequiredAccounts) != 1 || resp.ReconnectRequiredAccounts[0] != "old@example.com" {
		t.Fatalf("reconnect list = %v", resp.ReconnectRequiredAccounts)
	}
}

// Round-3 Low: an account whose stored key contains Cf
// (zero-width) characters is deletable via the panel instead of
// being rejected as an invalid email forever.
func TestDeleteAccountCfEmail(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	orig := revokeOAuthTokenFn
	revokeOAuthTokenFn = func(refresh, access string) {}
	t.Cleanup(func() { revokeOAuthTokenFn = orig })
	cfEmail := "a\u200b@example.com"
	if err := pool.MutateTokens(func(data map[string]drive.TokenRecord) error {
		data[cfEmail] = drive.TokenRecord{RefreshToken: "r"}
		data["b@example.com"] = drive.TokenRecord{RefreshToken: "r2"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("DELETE", "/api/storage/accounts/x", nil)
	req.SetPathValue("email", cfEmail)
	req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
	rec := httptest.NewRecorder()
	DeleteAccount(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete Cf account: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := pool.ReadTokens()[cfEmail]; ok {
		t.Fatal("Cf record still in store after delete")
	}
	if _, ok := pool.ReadTokens()["b@example.com"]; !ok {
		t.Fatal("unrelated account deleted")
	}
}
