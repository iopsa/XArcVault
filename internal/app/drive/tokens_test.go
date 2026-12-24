package drive

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"drivestash/internal/app/config"

	"golang.org/x/oauth2"
)

// ownPool builds an isolated pool+config (not the shared testPool).
func ownPool(t *testing.T) (*Pool, string) {
	t.Helper()
	dir := t.TempDir()
	creds := filepath.Join(dir, "credentials")
	if err := os.MkdirAll(creds, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", creds)
	cfgPath := filepath.Join(dir, "oauth_config.json")
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"abc"}`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	return NewPool(cfg), filepath.Join(creds, "oauth_tokens.json")
}

// A cancelled request context must not poison the pool: Load ignores it
// for client construction.
// Round-3 M8: Load respects caller cancellation (aborts before
// swapping, marks the pool dirty for a retry on the next
// credential save) instead of ignoring ctx entirely. Token
// sources still capture Background-lifetime contexts, so a
// completed load is never poisoned by a dead request ctx.
func TestLoadRespectsCancelledContext(t *testing.T) {
	p, tokensPath := ownPool(t)
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["a@example.com"] = TokenRecord{RefreshToken: "refresh-1", Scopes: []string{"https://www.googleapis.com/auth/drive"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.Load(ctx); err == nil {
		t.Fatal("Load with cancelled ctx succeeded")
	}
	if !p.ReloadDirty() {
		t.Fatal("cancelled load did not mark pool dirty")
	}
	if p.ClientByEmail("a@example.com") != nil {
		t.Fatal("cancelled load swapped in a snapshot")
	}
	if err := p.Load(context.Background()); err != nil {
		t.Fatalf("retry load: %v", err)
	}
	if p.ReloadDirty() {
		t.Fatal("successful retry did not clear dirty")
	}
	if p.ClientByEmail("a@example.com") == nil {
		t.Fatal("account not loaded on retry")
	}
	raw, err := os.ReadFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "refresh-1") {
		t.Fatal("refresh token persisted in plaintext")
	}
}

// Corrupt/unreadable store: Load and MutateTokens fail loudly, the
// previous pool snapshot and health survive, and the store file is
// never overwritten.
func TestCorruptStoreFailsLoudAndPreservesPool(t *testing.T) {
	p, tokensPath := ownPool(t)
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["a@example.com"] = TokenRecord{RefreshToken: "refresh-1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.markHealth("a@example.com", HealthReconnectRequired, "dead grant")

	if err := os.WriteFile(tokensPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Load(context.Background()); err == nil {
		t.Fatal("Load with corrupt store succeeded")
	}
	if p.ClientByEmail("a@example.com") == nil {
		t.Fatal("pool snapshot lost after failed Load")
	}
	if status, _ := p.AccountHealth("a@example.com"); status != HealthReconnectRequired {
		t.Fatalf("health not preserved across Load: %s", status)
	}
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["b@example.com"] = TokenRecord{RefreshToken: "refresh-2"}
		return nil
	}); err == nil {
		t.Fatal("MutateTokens over corrupt store succeeded")
	}
	raw, _ := os.ReadFile(tokensPath)
	if string(raw) != "{corrupt" {
		t.Fatalf("corrupt store was overwritten: %s", raw)
	}
	if _, err := p.ReadTokensErr(); err == nil {
		t.Fatal("ReadTokensErr swallowed corrupt store")
	}

	// Non-NotExist read error (store is a directory) also fails.
	if err := os.Remove(tokensPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(tokensPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := p.MutateTokens(func(map[string]TokenRecord) error { return nil }); err == nil {
		t.Fatal("MutateTokens over unreadable store succeeded")
	}
	if err := p.Load(context.Background()); err == nil {
		t.Fatal("Load with unreadable store succeeded")
	}
}

// A record with one undecryptable field must still have its plaintext
// refresh token sealed on rewrite.
func TestPlaintextRefreshSealedDespiteUndecryptableSibling(t *testing.T) {
	p, tokensPath := ownPool(t)
	stored := `{"a@example.com":{"token":"enc:v1:garbage","refresh_token":"plain-refresh","scopes":[]}}`
	if err := os.WriteFile(tokensPath, []byte(stored), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["b@example.com"] = TokenRecord{RefreshToken: "refresh-b"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "plain-refresh") {
		t.Fatalf("plaintext refresh token persisted: %s", raw)
	}
	if !strings.Contains(string(raw), "enc:v1:garbage") {
		t.Fatalf("undecryptable field was dropped/altered: %s", raw)
	}
}

type fakeTokenSource struct{ tok *oauth2.Token }

func (f fakeTokenSource) Token() (*oauth2.Token, error) { return f.tok, nil }

// Rotated refresh tokens returned by Google are persisted.
func TestPersistingTokenSourceRotation(t *testing.T) {
	p, _ := ownPool(t)
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["a@example.com"] = TokenRecord{RefreshToken: "refresh-old"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	src := &persistingTokenSource{
		pool:    p,
		email:   "a@example.com",
		inner:   fakeTokenSource{tok: &oauth2.Token{AccessToken: "at", RefreshToken: "refresh-new"}},
		current: "refresh-old",
	}
	if _, err := src.Token(); err != nil {
		t.Fatal(err)
	}
	if got := p.ReadTokens()["a@example.com"].RefreshToken; got != "refresh-new" {
		t.Fatalf("rotated refresh token not persisted: %q", got)
	}
	// Removed account is not resurrected by a late rotation.
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		delete(data, "a@example.com")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	src.inner = fakeTokenSource{tok: &oauth2.Token{AccessToken: "at", RefreshToken: "refresh-newer"}}
	if _, err := src.Token(); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.ReadTokens()["a@example.com"]; ok {
		t.Fatal("removed account resurrected by token rotation")
	}
}

// ReplaceTokensRaw seals plaintext and rejects corrupt JSON.
func TestReplaceTokensRawSealsAndValidates(t *testing.T) {
	p, tokensPath := ownPool(t)
	if err := p.ReplaceTokensRaw([]byte(`{"a@example.com":{"refresh_token":"plain-refresh"}}`)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "plain-refresh") {
		t.Fatalf("ReplaceTokensRaw persisted plaintext: %s", raw)
	}
	if err := p.ReplaceTokensRaw([]byte("{corrupt")); err == nil {
		t.Fatal("ReplaceTokensRaw accepted corrupt JSON")
	}
}
