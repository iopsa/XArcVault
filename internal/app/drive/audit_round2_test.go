package drive

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// Sticky reconnect health: cleared on backup import (ClearAllHealth),
// a successful probe afterwards heals, and a probe that started
// before the clear cannot mark health afterwards (generation guard).
func TestHealthGenerationGuardAndClearAll(t *testing.T) {
	p := guardTestPool(t)
	p.markHealth("a@example.com", HealthReconnectRequired, "dead grant")
	// Sticky within the generation: ok/error marks do not whitewash.
	p.markHealth("a@example.com", HealthOK, "")
	if status, _ := p.AccountHealth("a@example.com"); status != HealthReconnectRequired {
		t.Fatalf("sticky health = %s, want reconnect_required", status)
	}
	// A probe that started before the import clear...
	staleStamp := p.CaptureHealthStamp("a@example.com")
	p.ClearAllHealth()
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Fatalf("health after ClearAllHealth = %s, want ok", status)
	}
	// ...cannot re-stick the dead-grant verdict afterwards.
	p.markHealthStamp(staleStamp, HealthReconnectRequired, "dead grant")
	p.HandleAuthError(staleStamp, errString("invalid_grant"))
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Fatalf("stale probe re-marked health = %s, want ok", status)
	}
	// A probe starting after the clear marks normally, and a later
	// success after another clear heals.
	p.markHealth("a@example.com", HealthReconnectRequired, "dead again")
	if status, _ := p.AccountHealth("a@example.com"); status != HealthReconnectRequired {
		t.Fatalf("health = %s, want reconnect_required", status)
	}
	p.ClearHealth("a@example.com")
	p.markHealthStamp(p.CaptureHealthStamp("a@example.com"), HealthOK, "")
	if status, _ := p.AccountHealth("a@example.com"); status != HealthOK {
		t.Fatalf("healed health = %s, want ok", status)
	}
}

// Token-source contexts carry a bounded HTTP client but no context
// deadline (Background lifetime for future refreshes).
func TestOAuthHTTPContext(t *testing.T) {
	ctx := OAuthHTTPContext()
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		t.Fatal("OAuthHTTPContext has a deadline; token sources must keep Background lifetime")
	}
	client, ok := ctx.Value(oauth2.HTTPClient).(*http.Client)
	if !ok || client == nil {
		t.Fatal("OAuthHTTPContext carries no oauth2 HTTP client")
	}
	if client.Timeout != 30*time.Second {
		t.Fatalf("token HTTP timeout = %v, want 30s", client.Timeout)
	}
}

// Completing an upload releases the reservation and adjusts cached
// quota atomically: no double-count in account selection.
func TestReleaseAndAdjustQuotaNoDoubleCount(t *testing.T) {
	p := guardTestPool(t)
	p.quota["a@example.com"] = quotaEntry{
		val:     AccountQuota{Email: "a@example.com", Free: 100, Usage: 0, Health: HealthOK},
		expires: time.Now().Add(time.Minute),
	}
	res := p.NewUploadReservation("a@example.com")
	if !res.Grow(context.Background(), 30) {
		t.Fatal("Grow(30) failed")
	}
	res.ReleaseAndAdjustQuota(30)
	// Idempotent: a second completion must not adjust again.
	res.ReleaseAndAdjustQuota(30)
	res.Release()
	p.quotaMu.Lock()
	free := p.quota["a@example.com"].val.Free
	reserved := p.reserved["a@example.com"]
	p.quotaMu.Unlock()
	if free != 70 {
		t.Fatalf("cached free = %d, want 70 (adjusted once)", free)
	}
	if reserved != 0 {
		t.Fatalf("reserved = %d, want 0 after completion", reserved)
	}
	// Account selection sees exactly 70, not 70-30=40.
	email, maxFree := chooseBestAccount(
		[]AccountQuota{{Email: "a@example.com", Free: free, Health: HealthOK}},
		map[string]int64{"a@example.com": reserved}, 0)
	if email != "a@example.com" || maxFree != 70 {
		t.Fatalf("chooseBestAccount = %s/%d, want a@example.com/70", email, maxFree)
	}
}

// RemoveAccount deletes every case-variant key.
func TestRemoveAccountDeletesCaseVariants(t *testing.T) {
	p, _ := testPool(t)
	if err := os.MkdirAll(p.cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	store := `{"A@Example.com":{"refresh_token":"r1"},"a@example.COM":{"refresh_token":"r2"},"b@example.com":{"refresh_token":"r3"}}`
	if err := os.WriteFile(filepath.Join(p.cfg.CredentialsDir(), "oauth_tokens.json"), []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.RemoveAccount(context.Background(), "a@example.com"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(p.cfg.CredentialsDir(), "oauth_tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(data)), "a@example.com") {
		t.Fatalf("case-variant account survived removal: %s", data)
	}
	if !strings.Contains(string(data), "b@example.com") {
		t.Fatalf("unrelated account removed: %s", data)
	}
}
