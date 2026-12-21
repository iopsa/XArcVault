package drive

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"os"
	"reflect"
	"strings"
	"testing"
)

// Round 28 (Low): a hand-edited token-store key that does not
// normalize to a valid email ("a\uFEFF@x.com", "a b@x.com",
// "not-an-email") was pooled live — upload/download/primary
// could pick it — yet DeleteAccount rejected it with 400 and
// backup export refused it, so the panel showed an account that
// could never be removed. Pool load now skips such keys loudly
// (mirroring the round-27 service-account skip), so primary
// selection, quota and health never see them; the record itself
// is preserved on disk through mutations (no silent credential
// destruction) until the operator fixes the key by hand.

func TestValidAccountEmail(t *testing.T) {
	for _, email := range []string{
		"a@example.com",
		"a.b+c@sub.example.com",
		strings.Repeat("a", 308) + "@example.com", // exactly 320
	} {
		if !ValidAccountEmail(email) {
			t.Errorf("ValidAccountEmail(%q) = false, want true", email)
		}
	}
	for _, email := range []string{
		"",
		"not-an-email",
		"a\uFEFF@example.com", // internal FEFF
		"a b@example.com",     // internal space
		"a@@example.com",
		"a@example@com",
		"@example.com",
		"a@",
		" a@example.com", // unnormalized: callers normalize first
		strings.Repeat("a", 309) + "@example.com", // 321 > cap
	} {
		if ValidAccountEmail(email) {
			t.Errorf("ValidAccountEmail(%q) = true, want false", email)
		}
	}
}

const round28Store = `{
	"a@example.com": {"refresh_token":"refresh-a","scopes":["https://www.googleapis.com/auth/drive"]},
	"a\ufeff@example.com": {"refresh_token":"refresh-feff","scopes":["https://www.googleapis.com/auth/drive"]},
	"a b@example.com": {"refresh_token":"refresh-space","scopes":["https://www.googleapis.com/auth/drive"]},
	"not-an-email": {"refresh_token":"refresh-bare","scopes":["https://www.googleapis.com/auth/drive"]},
	" NOT-AN-EMAIL ": {"refresh_token":"refresh-bare-variant","scopes":["https://www.googleapis.com/auth/drive"]}
}`

var round28InvalidKeys = []string{
	"a\uFEFF@example.com",
	"a b@example.com",
	"not-an-email",
	" NOT-AN-EMAIL ",
}

func TestPoolLoadSkipsUnusableTokenKeys(t *testing.T) {
	p, tokensPath := ownPool(t)
	if err := os.WriteFile(tokensPath, []byte(round28Store), 0o600); err != nil {
		t.Fatal(err)
	}
	// A stale health mark for an unusable key must be pruned by
	// the load, like any removed account.
	p.markHealth("not-an-email", HealthReconnectRequired, "dead grant")

	var logBuf bytes.Buffer
	oldOut := log.Writer()
	log.SetOutput(&logBuf)
	loadErr := p.Load(context.Background())
	log.SetOutput(oldOut)
	if loadErr != nil {
		t.Fatal(loadErr)
	}

	if want := []string{"a@example.com"}; !reflect.DeepEqual(p.Emails(), want) {
		t.Errorf("Emails = %v, want only the valid %v", p.Emails(), want)
	}
	if p.Size() != 1 {
		t.Errorf("Size = %d, want 1 (unusable keys excluded)", p.Size())
	}
	if p.ClientByEmail("a@example.com") == nil {
		t.Error("valid account not pooled")
	}
	for _, key := range round28InvalidKeys {
		if p.ClientByEmail(key) != nil {
			t.Errorf("unusable key %q pooled as a client", key)
		}
		if p.OAuthEmailSet()[NormalizeAccountEmail(key)] {
			t.Errorf("unusable key %q in OAuthEmailSet", key)
		}
	}
	if status, _ := p.AccountHealth("not-an-email"); status != HealthOK {
		t.Errorf("health for skipped key = %s, want pruned (ok)", status)
	}
	// Loud log, redacted key (round 37): hash ref + length only,
	// and the fix (edit oauth_tokens.json) is spelled out.
	logs := logBuf.String()
	if !strings.Contains(logs, "Skipping OAuth account with unusable token-store key") {
		t.Errorf("load log lacks the skip warning:\n%s", logs)
	}
	if !strings.Contains(logs, safeKeyForLog("a\ufeff@example.com")) {
		t.Errorf("load log does not carry the FEFF key ref:\n%s", logs)
	}
	if strings.Contains(logs, "a\ufeff@example.com") {
		t.Errorf("load log leaks the raw FEFF key:\n%s", logs)
	}
	if !strings.Contains(logs, "oauth_tokens.json") {
		t.Errorf("load log lacks the fix instruction:\n%s", logs)
	}
	if strings.Contains(logs, "Loaded OAuth2 account: not-an-email") {
		t.Errorf("unusable key was loaded as an account:\n%s", logs)
	}
}

// Round 28: preservation — a mutation (here the plaintext-sealing
// rewrite Load itself triggers, then an explicit MutateTokens)
// keeps every unusable-key record on disk under its exact raw
// key, variants included, instead of dropping or collapsing it.
func TestMutationPreservesUnusableTokenKeys(t *testing.T) {
	p, tokensPath := ownPool(t)
	if err := os.WriteFile(tokensPath, []byte(round28Store), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertPreserved := func(stage string) {
		t.Helper()
		raw, err := os.ReadFile(tokensPath)
		if err != nil {
			t.Fatal(err)
		}
		var stored map[string]TokenRecord
		if err := json.Unmarshal(raw, &stored); err != nil {
			t.Fatal(err)
		}
		for _, key := range append(round28InvalidKeys, "a@example.com") {
			if _, ok := stored[key]; !ok {
				t.Errorf("%s: stored keys %v lack preserved %q", stage, keysOf(stored), key)
			}
		}
		// Records survive decryptable, not just present.
		got := p.ReadTokens()
		if got["not-an-email"].RefreshToken != "refresh-bare" {
			t.Errorf("%s: not-an-email refresh = %q, want preserved", stage, got["not-an-email"].RefreshToken)
		}
		if got[" NOT-AN-EMAIL "].RefreshToken != "refresh-bare-variant" {
			t.Errorf("%s: variant refresh = %q, want preserved (not collapsed)", stage, got[" NOT-AN-EMAIL "].RefreshToken)
		}
		if got["a\uFEFF@example.com"].RefreshToken != "refresh-feff" {
			t.Errorf("%s: FEFF-key refresh = %q, want preserved", stage, got["a\uFEFF@example.com"].RefreshToken)
		}
	}
	assertPreserved("after Load sealing rewrite")

	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["b@example.com"] = TokenRecord{RefreshToken: "refresh-b"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	assertPreserved("after MutateTokens")
	if got := p.ReadTokens()["b@example.com"].RefreshToken; got != "refresh-b" {
		t.Errorf("valid mutation lost: b refresh = %q", got)
	}
	// And a reload still pools only the valid accounts.
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"a@example.com", "b@example.com"}; !reflect.DeepEqual(p.Emails(), want) {
		t.Errorf("Emails after reload = %v, want %v", p.Emails(), want)
	}
}

func keysOf(m map[string]TokenRecord) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// Round 28: the log rendering of a hostile key cannot forge log
// lines and is capped. Round 37: it is hash-only, so the raw
// key/email never reaches the log at all.
func TestSafeKeyForLog(t *testing.T) {
	if got := safeKeyForLog("a\nb@example.com"); strings.Contains(got, "\n") ||
		strings.Contains(got, "example.com") || !strings.HasPrefix(got, "ref:") {
		t.Errorf("safeKeyForLog(newline key) = %q, want redacted hash", got)
	}
	long := strings.Repeat("x", 500) + "@example.com"
	if got := safeKeyForLog(long); len(got) > 200 || strings.Contains(got, "chars total") {
		t.Errorf("safeKeyForLog(long key) = %q..., want capped ref without length", got[:min(len(got), 60)])
	}
}
