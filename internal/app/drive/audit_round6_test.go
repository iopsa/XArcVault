package drive

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// Round 6 #1: MutateTokens normalizes the store centrally — keys
// trimmed+lowercased, variants deduped with Load's deterministic
// preference, blank keys dropped — even for a no-op mutator, so no
// mutator can leave a spelling behind for Load to resurrect.
func TestMutateTokensNormalizesVariantKeys(t *testing.T) {
	p, tokensPath := ownPool(t)
	store := `{
		" A@Example.com ": {"refresh_token":"a-case-space"},
		"A@example.com":   {"refresh_token":"a-case"},
		" a@example.com ": {"refresh_token":"a-space"},
		"a@example.com":   {"refresh_token":"a-exact"},
		" B@Example.com":  {"refresh_token":"b-case-space"},
		"b@example.COM":   {"refresh_token":"b-case"},
		"b@example.com ":  {"refresh_token":"b-space"},
		"   ":             {"refresh_token":"blank"}
	}`
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.MutateTokens(func(map[string]TokenRecord) error { return nil }); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]TokenRecord
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(stored))
	for k := range stored {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if want := []string{"a@example.com", "b@example.com"}; !reflect.DeepEqual(keys, want) {
		t.Fatalf("stored keys = %v, want canonical %v (raw: %s)", keys, want, raw)
	}
	got := p.ReadTokens()
	if got["a@example.com"].RefreshToken != "a-exact" {
		t.Fatalf("a preference = %q, want exact canonical a-exact", got["a@example.com"].RefreshToken)
	}
	if got["b@example.com"].RefreshToken != "b-space" {
		t.Fatalf("b preference = %q, want whitespace variant b-space over case variants", got["b@example.com"].RefreshToken)
	}
}

// Round 6 #1: a record the mutator rewrote under a variant spelling
// wins over an untouched canonical variant (reconnect intent), and
// is stored under the canonical key only.
func TestMutateTokensChangedVariantWins(t *testing.T) {
	p, tokensPath := ownPool(t)
	store := `{"a@example.com":{"refresh_token":"old"}," A@Example.com ":{"refresh_token":"older"}}`
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data[" A@Example.com "] = TokenRecord{RefreshToken: "new-grant"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got := p.ReadTokens()
	if len(got) != 1 || got["a@example.com"].RefreshToken != "new-grant" {
		t.Fatalf("store = %+v, want only canonical a@example.com=new-grant", got)
	}
}

// Round 6 #1: undecryptable handling is preserved through
// normalization — a lone undecryptable variant keeps its raw key and
// ciphertext (plaintext sibling fields still sealed), an
// undecryptable non-canonical variant beside a decryptable record
// is kept, and an undecryptable record on the canonical key yields
// that slot to the decryptable variant Load pools.
func TestMutateTokensPreservesUndecryptableVariants(t *testing.T) {
	// Lone undecryptable whitespace variant + unrelated mutation.
	p, tokensPath := ownPool(t)
	store := `{" A@Example.com ":{"token":"enc:v1:garbage","refresh_token":"plain-refresh"}}`
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["b@example.com"] = TokenRecord{RefreshToken: "refresh-b"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(tokensPath)
	if !strings.Contains(string(raw), `" A@Example.com "`) || !strings.Contains(string(raw), "enc:v1:garbage") {
		t.Fatalf("undecryptable variant not preserved as stored: %s", raw)
	}
	if strings.Contains(string(raw), "plain-refresh") {
		t.Fatalf("plaintext refresh persisted beside undecryptable sibling: %s", raw)
	}

	// Decryptable canonical + undecryptable whitespace variant: both
	// survive an unrelated mutation.
	p2, tokensPath2 := ownPool(t)
	store2 := `{"a@example.com":{"refresh_token":"refresh-a"}," A@Example.com ":{"token":"enc:v1:garbage2","refresh_token":"enc:v1:garbage3"}}`
	if err := os.WriteFile(tokensPath2, []byte(store2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p2.MutateTokens(func(data map[string]TokenRecord) error {
		data["b@example.com"] = TokenRecord{RefreshToken: "refresh-b"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	raw2, _ := os.ReadFile(tokensPath2)
	if !strings.Contains(string(raw2), "enc:v1:garbage2") || !strings.Contains(string(raw2), `" A@Example.com "`) {
		t.Fatalf("undecryptable variant beside decryptable record dropped: %s", raw2)
	}
	if got := p2.ReadTokens()["a@example.com"].RefreshToken; got != "refresh-a" {
		t.Fatalf("decryptable canonical = %q, want refresh-a", got)
	}

	// Undecryptable canonical + decryptable whitespace variant: the
	// decryptable (pooled) record takes the canonical key.
	p3, tokensPath3 := ownPool(t)
	store3 := `{"a@example.com":{"token":"enc:v1:garbage","refresh_token":"enc:v1:garbage"}," a@example.com ":{"refresh_token":"refresh-space"}}`
	if err := os.WriteFile(tokensPath3, []byte(store3), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p3.MutateTokens(func(map[string]TokenRecord) error { return nil }); err != nil {
		t.Fatal(err)
	}
	got3 := p3.ReadTokens()
	if len(got3) != 1 || got3["a@example.com"].RefreshToken != "refresh-space" {
		t.Fatalf("store = %+v, want only canonical decryptable refresh-space", got3)
	}
	raw3, _ := os.ReadFile(tokensPath3)
	if strings.Contains(string(raw3), "garbage") || strings.Contains(string(raw3), `" a@example.com "`) {
		t.Fatalf("undecryptable canonical / variant key survived: %s", raw3)
	}
}

// Round 6 #1: RemoveAccount deletes every case/whitespace variant
// (and normalizes its own argument).
func TestRemoveAccountDeletesWhitespaceVariants(t *testing.T) {
	p, tokensPath := ownPool(t)
	store := `{"a@example.com":{"refresh_token":"r1"}," A@Example.com ":{"refresh_token":"r2"},"a@example.COM":{"refresh_token":"r3"},"b@example.com":{"refresh_token":"r4"}}`
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.RemoveAccount(context.Background(), " A@Example.com "); err != nil {
		t.Fatal(err)
	}
	got := p.ReadTokens()
	if len(got) != 1 || got["b@example.com"].RefreshToken != "r4" {
		t.Fatalf("store after RemoveAccount = %+v, want only b@example.com", got)
	}
	if p.ClientByEmail("a@example.com") != nil {
		t.Fatal("removed account still pooled")
	}
}

// Round 6 #1: rotation CAS is judged on the deterministic-preference
// decryptable variant and, on a match, deletes ALL variants and
// writes the updated record under the canonical key; on a mismatch
// (reconnect) or removal it applies nothing and resurrects nothing.
func TestRotationCASCollapsesAllVariants(t *testing.T) {
	write := func(t *testing.T, store string) (*Pool, string) {
		t.Helper()
		p, tokensPath := ownPool(t)
		if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
			t.Fatal(err)
		}
		return p, tokensPath
	}

	// Exact canonical preferred; every variant collapses to it.
	p, _ := write(t, `{
		"a@example.com":{"refresh_token":"r-exact","client_id":"exact-id"},
		" a@example.com ":{"refresh_token":"r-space","client_id":"space-id"},
		"A@example.com":{"refresh_token":"r-case","client_id":"case-id"},
		"b@example.com":{"refresh_token":"r-b"}}`)
	applied, err := p.persistRotatedRefreshToken("a@example.com", "r-exact", "r-rotated")
	if err != nil || !applied {
		t.Fatalf("rotation applied=%v err=%v, want true/nil", applied, err)
	}
	got := p.ReadTokens()
	if len(got) != 2 || got["a@example.com"].RefreshToken != "r-rotated" || got["a@example.com"].ClientID != "exact-id" {
		t.Fatalf("store after rotation = %+v, want canonical a=r-rotated/exact-id + b", got)
	}

	// No exact key: whitespace variant is the pooled record; the
	// stale case variant must not survive the rotation.
	p2, _ := write(t, `{
		" a@example.com ":{"refresh_token":"r-space","client_id":"space-id"},
		"A@example.com":{"refresh_token":"r-case","client_id":"case-id"}}`)
	applied, err = p2.persistRotatedRefreshToken(" A@Example.com ", "r-space", "r-rotated")
	if err != nil || !applied {
		t.Fatalf("whitespace rotation applied=%v err=%v, want true/nil", applied, err)
	}
	got2 := p2.ReadTokens()
	if len(got2) != 1 || got2["a@example.com"].RefreshToken != "r-rotated" || got2["a@example.com"].ClientID != "space-id" {
		t.Fatalf("store after whitespace rotation = %+v, want only canonical a=r-rotated/space-id", got2)
	}

	// Superseded by a reconnect (exact canonical is a newer grant):
	// the old whitespace variant matching expected must not let the
	// stale rotation overwrite it.
	p3, _ := write(t, `{
		"a@example.com":{"refresh_token":"r-new-grant"},
		" a@example.com ":{"refresh_token":"r-old"}}`)
	applied, err = p3.persistRotatedRefreshToken("a@example.com", "r-old", "r-rotated")
	if err != nil || applied {
		t.Fatalf("superseded rotation applied=%v err=%v, want false/nil", applied, err)
	}
	got3 := p3.ReadTokens()
	if len(got3) != 1 || got3["a@example.com"].RefreshToken != "r-new-grant" {
		t.Fatalf("store after superseded rotation = %+v, want only canonical r-new-grant", got3)
	}

	// Removed account: no resurrection, whatever the spelling.
	p4, _ := write(t, `{"b@example.com":{"refresh_token":"r-b"}}`)
	applied, err = p4.persistRotatedRefreshToken("a@example.com", "r-old", "r-rotated")
	if err != nil || applied {
		t.Fatalf("removed-account rotation applied=%v err=%v, want false/nil", applied, err)
	}
	if _, ok := p4.ReadTokens()["a@example.com"]; ok {
		t.Fatal("removed account resurrected by rotation")
	}

	// Undecryptable exact + decryptable whitespace variant matching
	// expected (the record Load pooled): rotation applies and every
	// variant, undecryptable included, collapses to canonical.
	p5, tokensPath5 := write(t, `{
		"a@example.com":{"token":"enc:v1:garbage","refresh_token":"enc:v1:garbage"},
		" a@example.com ":{"refresh_token":"r-space"}}`)
	applied, err = p5.persistRotatedRefreshToken("a@example.com", "r-space", "r-rotated")
	if err != nil || !applied {
		t.Fatalf("undecryptable-exact rotation applied=%v err=%v, want true/nil", applied, err)
	}
	got5 := p5.ReadTokens()
	if len(got5) != 1 || got5["a@example.com"].RefreshToken != "r-rotated" {
		t.Fatalf("store after undecryptable-exact rotation = %+v, want only canonical r-rotated", got5)
	}
	if raw, _ := os.ReadFile(tokensPath5); strings.Contains(string(raw), "garbage") {
		t.Fatalf("undecryptable variant survived applied rotation: %s", raw)
	}
}

// Round 6 #2: the shared service-account candidate reader bounds
// regular files at 1 MiB and refuses non-regular files.
func TestReadServiceAccountCandidateBounds(t *testing.T) {
	dir := t.TempDir()

	small := filepath.Join(dir, "small.json")
	if err := os.WriteFile(small, []byte(`{"type":"service_account"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := ReadServiceAccountCandidate(small)
	if err != nil || string(data) != `{"type":"service_account"}` {
		t.Fatalf("small candidate = %q, %v", data, err)
	}

	exact := filepath.Join(dir, "exact.json")
	if err := os.WriteFile(exact, make([]byte, MaxServiceAccountBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadServiceAccountCandidate(exact); err != nil || len(data) != MaxServiceAccountBytes {
		t.Fatalf("exactly-1MiB candidate len=%d err=%v, want ok", len(data), err)
	}

	huge := filepath.Join(dir, "huge.json")
	if err := os.WriteFile(huge, make([]byte, MaxServiceAccountBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadServiceAccountCandidate(huge); err == nil {
		t.Fatal("huge candidate read without error")
	}

	if _, err := ReadServiceAccountCandidate(dir); err == nil {
		t.Fatal("directory candidate read without error")
	}
	if _, err := ReadServiceAccountCandidate(filepath.Join(dir, "absent.json")); !os.IsNotExist(err) {
		t.Fatalf("absent candidate err = %v, want NotExist", err)
	}
}

// Round 6 #2: pool load skips (and logs) a huge .json candidate
// instead of slurping it; real accounts still pool.
func TestPoolLoadSkipsHugeServiceAccountCandidate(t *testing.T) {
	p, tokensPath := ownPool(t)
	creds := filepath.Dir(tokensPath)
	if err := os.WriteFile(filepath.Join(creds, "huge.json"), make([]byte, MaxServiceAccountBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	store := `{"a@example.com":{"refresh_token":"r","scopes":["https://www.googleapis.com/auth/drive"]}}`
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	// Round-5: the skipped candidate surfaces as degraded
	// (snapshot still installs, dirty stays for retry).
	if err := p.Load(context.Background()); !errors.Is(err, ErrPoolLoadDegraded) {
		t.Fatalf("Load err = %v, want ErrPoolLoadDegraded", err)
	}
	if p.ClientByEmail("a@example.com") == nil || p.Size() != 1 {
		t.Fatalf("pool = %v, want only a@example.com", p.Emails())
	}
}
