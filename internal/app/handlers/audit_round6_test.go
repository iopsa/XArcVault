package handlers

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
)

// encRound6 encrypts a token value with the config's token key, as
// the real store holds it.
func encRound6(t *testing.T, cfg *config.Config) func(string) string {
	t.Helper()
	aead, err := crypto.NewSecretAEAD(cfg.TokenKey())
	if err != nil {
		t.Fatal(err)
	}
	return func(v string) string {
		e, err := crypto.EncryptSecret(aead, v)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
}

// deleteRound6 runs DeleteAccount for a@example.com with step-up
// proof, capturing revoked refresh tokens (revocation is async).
func deleteRound6(t *testing.T, cfg *config.Config, pool *drive.Pool) (*httptest.ResponseRecorder, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var revoked []string
	orig := revokeOAuthTokenFn
	revokeOAuthTokenFn = func(refresh, access string) {
		mu.Lock()
		revoked = append(revoked, refresh)
		mu.Unlock()
	}
	t.Cleanup(func() { revokeOAuthTokenFn = orig })
	req := httptest.NewRequest("DELETE", "/api/storage/accounts/a@example.com", nil)
	req.SetPathValue("email", "a@example.com")
	req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
	rec := httptest.NewRecorder()
	DeleteAccount(cfg, pool).ServeHTTP(rec, req)
	return rec, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), revoked...)
	}
}

// waitRevokedRound6 polls until n revocations landed or times out.
func waitRevokedRound6(t *testing.T, revoked func() []string, n int) []string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := revoked()
		if len(got) >= n || time.Now().After(deadline) {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Round 6 #1: a store holding ONLY a whitespace-variant key for the
// account deletes successfully (Load pools it as a@example.com, so
// a 404 here would leave a live account the panel shows but cannot
// remove), revokes its grant, and leaves other accounts alone.
func TestDeleteAccountWhitespaceOnlyStore(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	enc := encRound6(t, cfg)
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	store := fmt.Sprintf(`{
		" a@example.com ":{"token":%q,"refresh_token":%q,"scopes":["https://www.googleapis.com/auth/drive"]},
		"b@example.com":{"token":%q,"refresh_token":%q,"scopes":["https://www.googleapis.com/auth/drive"]}
	}`, enc("access-a"), enc("refresh-a"), enc("access-b"), enc("refresh-b"))
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}

	rec, revoked := deleteRound6(t, cfg, pool)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete whitespace-variant account: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	data, _ := os.ReadFile(tokensPath)
	if strings.Contains(strings.ToLower(string(data)), "a@example.com") {
		t.Fatalf("whitespace-variant account survived deletion: %s", data)
	}
	if !strings.Contains(string(data), "b@example.com") {
		t.Fatalf("unrelated account removed: %s", data)
	}
	if got := waitRevokedRound6(t, revoked, 1); len(got) != 1 || got[0] != "refresh-a" {
		t.Fatalf("revoked = %v, want [refresh-a]", got)
	}
	if pool.ClientByEmail("a@example.com") != nil {
		t.Fatal("deleted account still pooled")
	}
}

// Round 6 #1: whitespace-variant OAuth grant plus a same-email
// service account: both are removed in the one operation.
func TestDeleteAccountWhitespaceVariantPlusServiceAccount(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	enc := encRound6(t, cfg)
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	store := fmt.Sprintf(`{" A@Example.com ":{"token":%q,"refresh_token":%q,"scopes":["https://www.googleapis.com/auth/drive"]}}`,
		enc("access-a"), enc("refresh-a"))
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	saPath := filepath.Join(cfg.CredentialsDir(), "sa.json")
	sa := `{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----","client_email":"a@example.com"}`
	if err := os.WriteFile(saPath, []byte(sa), 0o600); err != nil {
		t.Fatal(err)
	}

	rec, revoked := deleteRound6(t, cfg, pool)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete whitespace-variant + SA: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"service_account_removed":true`) {
		t.Fatalf("response does not report service account removal: %s", rec.Body.String())
	}
	if _, err := os.Stat(saPath); !os.IsNotExist(err) {
		t.Fatalf("service account file survived: %v", err)
	}
	data, _ := os.ReadFile(tokensPath)
	if strings.Contains(strings.ToLower(string(data)), "a@example.com") {
		t.Fatalf("whitespace-variant grant survived deletion: %s", data)
	}
	if got := waitRevokedRound6(t, revoked, 1); len(got) != 1 || got[0] != "refresh-a" {
		t.Fatalf("revoked = %v, want [refresh-a]", got)
	}
	if pool.ClientByEmail("a@example.com") != nil || pool.Size() != 0 {
		t.Fatalf("pool after delete = %v, want empty", pool.Emails())
	}
}

// Round 6 #1: every variant grant (exact + whitespace + case) is
// captured and revoked, not just the case variants.
func TestDeleteAccountAllVariantsRevoked(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	enc := encRound6(t, cfg)
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	store := fmt.Sprintf(`{
		"a@example.com":{"refresh_token":%q,"scopes":["https://www.googleapis.com/auth/drive"]},
		" a@example.com ":{"refresh_token":%q,"scopes":["https://www.googleapis.com/auth/drive"]},
		"A@Example.COM":{"refresh_token":%q,"scopes":["https://www.googleapis.com/auth/drive"]}
	}`, enc("refresh-1"), enc("refresh-2"), enc("refresh-3"))
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}

	rec, revoked := deleteRound6(t, cfg, pool)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete all variants: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	data, _ := os.ReadFile(tokensPath)
	if strings.Contains(strings.ToLower(string(data)), "a@example.com") {
		t.Fatalf("variant account survived deletion: %s", data)
	}
	got := waitRevokedRound6(t, revoked, 3)
	if len(got) != 3 {
		t.Fatalf("revoked = %v, want all three variant grants", got)
	}
	joined := strings.Join(got, ",")
	for _, want := range []string{"refresh-1", "refresh-2", "refresh-3"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("revoked = %v, missing %s", got, want)
		}
	}
}

// Round 6 #2: backup paths error on a huge .json candidate instead
// of slurping it — both the export snapshot and the import
// collision check.
func TestBackupHugeServiceAccountCandidateErrors(t *testing.T) {
	dir := t.TempDir()
	huge := filepath.Join(dir, "huge.json")
	if err := os.WriteFile(huge, make([]byte, drive.MaxServiceAccountBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readServiceAccounts(dir); err == nil {
		t.Fatal("readServiceAccounts over huge candidate succeeded")
	}
	if _, err := serviceAccountCollision(dir, map[string][]byte{"huge.json": []byte(`{}`)}); err == nil {
		t.Fatal("serviceAccountCollision over huge candidate succeeded")
	}
	// A huge non-colliding candidate does not block the collision
	// check for other names (it is only read when it collides).
	if name, err := serviceAccountCollision(dir, map[string][]byte{"other.json": []byte(`{}`)}); err != nil || name != "" {
		t.Fatalf("non-colliding collision check = %q, %v; want empty/nil", name, err)
	}
}
