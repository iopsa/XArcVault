package drive

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// #4: case-variant and duplicate token-record keys are refused at
// decode and at encode, so a plaintext shadow secret can never be
// preserved through a rewrite.
func TestTokenRecordVariantAndDuplicateKeysRefused(t *testing.T) {
	for name, raw := range map[string]string{
		"Refresh_Token shadow": `{"Refresh_Token":"plain","refresh_token":"enc:v1:x"}`,
		"Client_Secret shadow": `{"Client_Secret":"plain","refresh_token":"enc:v1:x"}`,
		"Token shadow":         `{"Token":"plain","refresh_token":"enc:v1:x"}`,
		"duplicate refresh":    `{"refresh_token":"plain","refresh_token":"enc:v1:x"}`,
		"variant alone":        `{"Refresh_Token":"plain"}`,
	} {
		var rec TokenRecord
		if err := json.Unmarshal([]byte(raw), &rec); err == nil {
			t.Errorf("%s: Unmarshal succeeded, want refusal", name)
		}
	}
	// Genuinely unknown keys still round-trip.
	var rec TokenRecord
	if err := json.Unmarshal([]byte(`{"refresh_token":"enc:v1:x","future_field":1}`), &rec); err != nil {
		t.Fatalf("unknown field refused: %v", err)
	}
	out, err := json.Marshal(rec)
	if err != nil || !strings.Contains(string(out), "future_field") {
		t.Fatalf("unknown field not preserved: %s %v", out, err)
	}
	// A programmatically built variant shadow refuses to marshal.
	rec.Extra = map[string]json.RawMessage{"Refresh_Token": json.RawMessage(`"plain"`)}
	if _, err := json.Marshal(rec); err == nil {
		t.Fatal("Marshal persisted a Refresh_Token shadow")
	}
	if tokensFullyEncrypted(map[string]TokenRecord{"a@example.com": rec}) {
		t.Fatal("tokensFullyEncrypted no-oped over a variant shadow")
	}
	// Duplicate top-level account keys refuse too.
	if err := checkTokenStoreTopLevelKeys([]byte(
		`{"a@example.com":{},"a@example.com":{}}`)); err == nil {
		t.Fatal("duplicate account key accepted")
	}
}

// #12: InvalidateQuota drops every cached quota (the settings cap
// change path) and bumps the generation so an in-flight probe
// cannot re-cache a stale-cap result.
func TestInvalidateQuotaAll(t *testing.T) {
	p := &Pool{quota: map[string]quotaEntry{
		"a@example.com": {val: AccountQuota{Email: "a@example.com", Free: 1}, expires: time.Now().Add(time.Minute)},
		"b@example.com": {val: AccountQuota{Email: "b@example.com", Free: 2}, expires: time.Now().Add(time.Minute)},
	}}
	gen := p.quotaGenerationFor("a@example.com")
	p.InvalidateQuotaAll()
	if len(p.quota) != 0 {
		t.Fatalf("quota cache not cleared: %v", p.quota)
	}
	// A probe that started before the invalidation cannot store.
	p.storeQuotaGen("a@example.com", AccountQuota{Email: "a@example.com", Free: 1}, gen)
	if len(p.quota) != 0 {
		t.Fatal("stale-generation quota stored after invalidation")
	}
}
