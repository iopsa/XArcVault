package drive

import (
	"context"
	"os"
	"reflect"
	"testing"
)

// Round 5 #5: Pool Load normalizes token keys (trim + lowercase)
// and dedupes case/whitespace variants of one account
// deterministically, instead of pooling each spelling as a
// distinct account.
func TestNormalizedTokenAccountsDedupe(t *testing.T) {
	tokens := map[string]TokenRecord{
		// b: exact canonical key must win, then whitespace-only
		// variant, then case-only, then case+whitespace.
		" B@Example.com ": {RefreshToken: "b-case-space"},
		"B@example.com":   {RefreshToken: "b-case"},
		" b@example.com ": {RefreshToken: "b-space"},
		"b@example.com":   {RefreshToken: "b-exact"},
		// a: no exact key; whitespace-only variant beats
		// case+whitespace.
		" A@Example.com": {RefreshToken: "a-case-space"},
		"a@example.com ": {RefreshToken: "a-space"},
		// Whitespace-only / empty keys normalize away entirely.
		"   ": {RefreshToken: "blank"},
		"":    {RefreshToken: "empty"},
	}
	got := normalizedTokenAccounts(tokens)
	if len(got) != 2 || got[0].email != "a@example.com" || got[1].email != "b@example.com" {
		t.Fatalf("accounts = %+v, want sorted [a@example.com b@example.com]", got)
	}
	refresh := func(acct tokenAccountCandidates) []string {
		out := []string{}
		for _, rec := range acct.records {
			out = append(out, rec.RefreshToken)
		}
		return out
	}
	if want := []string{"a-space", "a-case-space"}; !reflect.DeepEqual(refresh(got[0]), want) {
		t.Fatalf("a preference = %v, want %v", refresh(got[0]), want)
	}
	if want := []string{"b-exact", "b-space", "b-case", "b-case-space"}; !reflect.DeepEqual(refresh(got[1]), want) {
		t.Fatalf("b preference = %v, want %v", refresh(got[1]), want)
	}
	// Deterministic across map iteration order.
	for i := 0; i < 20; i++ {
		again := normalizedTokenAccounts(tokens)
		if !reflect.DeepEqual(refresh(again[0]), refresh(got[0])) ||
			!reflect.DeepEqual(refresh(again[1]), refresh(got[1])) {
			t.Fatalf("run %d: preference order changed: %+v", i, again)
		}
	}
}

// Round 5 #5 (Load level): variant keys pool as ONE account under
// the normalized email, in the OAuth set and the email order.
func TestPoolLoadNormalizesTokenKeys(t *testing.T) {
	p, tokensPath := ownPool(t)
	store := `{
		" B@Example.com ": {"refresh_token":"refresh-b1","scopes":["https://www.googleapis.com/auth/drive"]},
		"b@example.COM": {"refresh_token":"refresh-b2","scopes":["https://www.googleapis.com/auth/drive"]},
		"a@example.com": {"refresh_token":"refresh-a","scopes":["https://www.googleapis.com/auth/drive"]},
		"   ": {"refresh_token":"refresh-blank","scopes":["https://www.googleapis.com/auth/drive"]}
	}`
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"a@example.com", "b@example.com"}; !reflect.DeepEqual(p.Emails(), want) {
		t.Fatalf("Emails = %v, want %v", p.Emails(), want)
	}
	if p.Size() != 2 {
		t.Fatalf("Size = %d, want 2 (variants deduped, blank dropped)", p.Size())
	}
	if p.ClientByEmail("b@example.com") == nil {
		t.Fatal("normalized b@example.com not pooled")
	}
	for _, variant := range []string{" B@Example.com ", "b@example.COM", "B@example.com", "   "} {
		if p.ClientByEmail(variant) != nil {
			t.Fatalf("variant key %q pooled as its own account", variant)
		}
	}
	oauth := p.OAuthEmailSet()
	if len(oauth) != 2 || !oauth["a@example.com"] || !oauth["b@example.com"] {
		t.Fatalf("OAuthEmailSet = %v, want normalized a+b", oauth)
	}
}
