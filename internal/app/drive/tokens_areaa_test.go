package drive

import (
	"os"
	"strings"
	"testing"
	"time"
)

// Unknown token-record fields survive read-modify-write cycles.
func TestTokenUnknownFieldsPreserved(t *testing.T) {
	p, tokensPath := ownPool(t)
	if err := os.WriteFile(tokensPath,
		[]byte(`{"a@example.com":{"refresh_token":"refresh-1","scopes":["https://www.googleapis.com/auth/drive"],"future_field":{"x":1},"quota_hint":42}}`),
		0o600); err != nil {
		t.Fatal(err)
	}
	// Mutate an unrelated account; a@ must round-trip intact.
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["b@example.com"] = TokenRecord{RefreshToken: "refresh-2", Scopes: []string{"https://www.googleapis.com/auth/drive"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "future_field") || !strings.Contains(string(raw), "quota_hint") {
		t.Fatalf("unknown token fields lost: %s", raw)
	}
	if strings.Contains(string(raw), "refresh-1") {
		t.Fatalf("refresh token persisted in plaintext: %s", raw)
	}
}

// Token mutations exclude backup export/import via the shared config
// token lock.
func TestMutateTokensExcludesBackupLock(t *testing.T) {
	p, _ := ownPool(t)
	unlock := p.cfg.LockTokens()
	done := make(chan error, 1)
	go func() {
		done <- p.MutateTokens(func(data map[string]TokenRecord) error {
			data["a@example.com"] = TokenRecord{RefreshToken: "r", Scopes: []string{"https://www.googleapis.com/auth/drive"}}
			return nil
		})
	}()
	select {
	case err := <-done:
		t.Fatalf("MutateTokens ran while backup token lock held (err=%v)", err)
	case <-time.After(150 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("MutateTokens never completed after lock release")
	}
}
