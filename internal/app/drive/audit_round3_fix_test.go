package drive

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
)

// M4: legacy unbound v2 tokens are resealed bound proactively by
// EnsureTokensEncrypted (Load), idempotently, and the resealed
// ciphertext no longer transplants to another account/field.
func TestEnsureTokensEncryptedResealsUnbound(t *testing.T) {
	p, tokensPath := testPool(t)
	aead, err := p.tokenAEAD()
	if err != nil {
		t.Fatal(err)
	}
	unbound, err := crypto.EncryptSecret(aead, "refresh-legacy")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]TokenRecord{
		"a@example.com": {RefreshToken: unbound},
	})
	if err := os.WriteFile(tokensPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.EnsureTokensEncrypted(); err != nil {
		t.Fatal(err)
	}
	raw1, _ := os.ReadFile(tokensPath)
	var stored map[string]TokenRecord
	if err := json.Unmarshal(raw1, &stored); err != nil {
		t.Fatal(err)
	}
	sealed := stored["a@example.com"].RefreshToken
	if crypto.SecretNeedsReseal(aead, sealed, secretBinding("a@example.com", "refresh_token")) {
		t.Fatal("stored token still not canonical-bound after ensure")
	}
	if _, err := decryptSecretField(aead, "b@example.com", "refresh_token", sealed); err == nil {
		t.Fatal("resealed token transplanted to another account")
	}
	if got := p.ReadTokens()["a@example.com"].RefreshToken; got != "refresh-legacy" {
		t.Fatalf("token after reseal = %q", got)
	}
	// Idempotent: second ensure does not rewrite the store.
	if err := p.EnsureTokensEncrypted(); err != nil {
		t.Fatal(err)
	}
	raw2, _ := os.ReadFile(tokensPath)
	if string(raw1) != string(raw2) {
		t.Fatal("second ensure rewrote an already-bound store")
	}
}

// M5: a record sealed bound to the legacy FEFF-edged raw key still
// opens, and ensure reseals it under the canonical binding/key.
func TestLegacyFEFFBoundRecordMigrates(t *testing.T) {
	p, tokensPath := testPool(t)
	aead, err := p.tokenAEAD()
	if err != nil {
		t.Fatal(err)
	}
	rawKey := "\uFEFFa@example.com"
	sealed, err := crypto.EncryptSecretBound(aead, "refresh-feff",
		"drive:"+strings.ToLower(strings.TrimSpace(rawKey))+":refresh_token")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]TokenRecord{rawKey: {RefreshToken: sealed}})
	if err := os.WriteFile(tokensPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := p.ReadTokens()[rawKey].RefreshToken; got != "refresh-feff" {
		t.Fatalf("legacy FEFF-bound record did not open: %q", got)
	}
	if err := p.EnsureTokensEncrypted(); err != nil {
		t.Fatal(err)
	}
	if got := p.ReadTokens()["a@example.com"].RefreshToken; got != "refresh-feff" {
		t.Fatalf("canonical record after migration = %q", got)
	}
	raw, _ := os.ReadFile(tokensPath)
	var stored map[string]TokenRecord
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if crypto.SecretNeedsReseal(aead, stored["a@example.com"].RefreshToken,
		secretBinding("a@example.com", "refresh_token")) {
		t.Fatal("migrated record not canonical-bound")
	}
}

// M3: SA appear + SA key rotation bump the health generation and
// clear a sticky mark; an unchanged SA reload does not.
func TestHealthGenBumpsOnSAIdentityChange(t *testing.T) {
	p, _ := ownPool(t)
	credsDir := p.cfg.CredentialsDir()
	writeSA := func() {
		t.Helper()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]string{
			"type":         "service_account",
			"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
			"client_email": "sa@example.com",
		})
		if err := os.WriteFile(filepath.Join(credsDir, "sa.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeSA()
	stampBefore := p.CaptureHealthStamp("sa@example.com")
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Appearing account: pre-appear stamp is stale.
	p.markHealthStamp(stampBefore, HealthReconnectRequired, "stale")
	if status, _ := p.AccountHealth("sa@example.com"); status != HealthOK {
		t.Fatalf("pre-appear stamp marked SA account: %s", status)
	}
	p.markHealth("sa@example.com", HealthReconnectRequired, "dead key")
	// Unchanged reload keeps the sticky mark.
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if status, _ := p.AccountHealth("sa@example.com"); status != HealthReconnectRequired {
		t.Fatalf("unchanged SA reload whitewashed health: %s", status)
	}
	// Key rotation: new identity clears it.
	writeSA()
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if status, _ := p.AccountHealth("sa@example.com"); status != HealthOK {
		t.Fatalf("SA key rotation did not heal health: %s", status)
	}
}

// M3: client_id fix with the same refresh token clears a sticky
// mark (grant identity includes the effective client pair).
func TestHealthGenBumpsOnClientIDFix(t *testing.T) {
	p, _ := ownPool(t)
	seed := func(clientID string) {
		t.Helper()
		if err := p.MutateTokens(func(data map[string]TokenRecord) error {
			data["a@example.com"] = TokenRecord{RefreshToken: "refresh-1", ClientID: clientID, ClientSecret: "s"}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	seed("wrong.apps.googleusercontent.com")
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.markHealth("a@example.com", HealthReconnectRequired, "wrong client")
	seed("right.apps.googleusercontent.com")
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Fatalf("client_id fix did not heal health: %s", status)
	}
}

// M2: empty client ID + stored secret + no configured secret must
// not fabricate a pair; ReconnectRequiredAccounts names mismatched
// and unknown-pairing accounts.
func TestEmptyClientIDPairingAndReconnectList(t *testing.T) {
	p, _ := ownPool(t)
	if got := p.oauthClientSecret(TokenRecord{ClientSecret: "old-secret"}); got != "" {
		t.Fatalf("empty-ID record paired old secret with configured ID: %q", got)
	}
	if err := p.cfg.ApplyOAuthCredentials("cfg.apps.googleusercontent.com", "cfg-secret", "https://example.com/cb"); err != nil {
		t.Fatal(err)
	}
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["same@example.com"] = TokenRecord{RefreshToken: "r", ClientID: "cfg.apps.googleusercontent.com", ClientSecret: "cfg-secret"}
		data["old@example.com"] = TokenRecord{RefreshToken: "r", ClientID: "old.apps.googleusercontent.com", ClientSecret: "old-secret"}
		data["unknown@example.com"] = TokenRecord{RefreshToken: "r", ClientSecret: "mystery-secret"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	list, err := p.ReconnectRequiredAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0] != "old@example.com" || list[1] != "unknown@example.com" {
		t.Fatalf("reconnect list = %v", list)
	}
}

// M1/M8: a failed Load marks the pool dirty (cleared by the next
// success) and ReloadThrottled does not burn the success cooldown.
func TestReloadDirtyAndThrottledFailure(t *testing.T) {
	p, tokensPath := testPool(t)
	if err := os.WriteFile(tokensPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p.ReloadThrottled(context.Background()) {
		t.Fatal("ReloadThrottled reported success on corrupt store")
	}
	if !p.ReloadDirty() {
		t.Fatal("failed load did not mark pool dirty")
	}
	// Fix the store; the failure cooldown is short, so after it
	// expires the throttled reload succeeds (the old code burned
	// the full 60s success cooldown on failure).
	if err := os.WriteFile(tokensPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.refreshMu.Lock()
	p.lastRefreshFail = time.Now().Add(-reloadFailCooldown - time.Second)
	p.refreshMu.Unlock()
	if !p.ReloadThrottled(context.Background()) {
		t.Fatal("ReloadThrottled did not retry after failure cooldown")
	}
	if p.ReloadDirty() {
		t.Fatal("successful load did not clear dirty")
	}
}

// M6: InvalidateQuota with no emails is a no-op; All clears.
func TestInvalidateQuotaEmptyIsNoOp(t *testing.T) {
	p := &Pool{quota: map[string]quotaEntry{
		"a@example.com": {val: AccountQuota{Email: "a@example.com", Free: 1}, expires: time.Now().Add(time.Minute)},
	}}
	gen := p.quotaGenerationFor("a@example.com")
	p.InvalidateQuota()
	if len(p.quota) != 1 || p.quotaGenerationFor("a@example.com") != gen {
		t.Fatal("empty InvalidateQuota was not a no-op")
	}
	p.InvalidateQuota("a@example.com")
	if len(p.quota) != 0 {
		t.Fatal("named invalidation did not drop the entry")
	}
}

// M7: pending deductions for removed/expired accounts are pruned
// on append.
func TestPendingDeductionsPrunedOnAppend(t *testing.T) {
	p := &Pool{
		quota: map[string]quotaEntry{},
		pendingDeductions: map[string]pendingDeductionList{
			"gone@example.com": {entries: []pendingQuotaDeduction{{bytes: 5, expires: time.Now().Add(-time.Minute)}}, total: 5},
		},
	}
	p.AdjustQuotaAfterUpload("a@example.com", 10)
	if _, ok := p.pendingDeductions["gone@example.com"]; ok {
		t.Fatal("expired deduction for removed account not pruned")
	}
	if len(p.pendingDeductions["a@example.com"].entries) != 1 || p.pendingDeductions["a@example.com"].total != 10 {
		t.Fatal("new deduction missing")
	}
}
