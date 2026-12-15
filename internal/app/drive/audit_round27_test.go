package drive

import (
	"encoding/json"
	"strings"
	"testing"
)

// Round 27 (Low): a token record's client_id was used verbatim
// from a hand-edited store — leading whitespace/FEFF was sent
// to Google as-is and a whitespace-only value counted as set,
// blocking the config fallback. The pool trims the record
// value and falls back when nothing usable remains.
func TestOAuthClientIDTrimsRecordAndFallsBack(t *testing.T) {
	pool, _ := ownPool(t)
	if err := pool.cfg.ApplyOAuthCredentials("cfg.apps.googleusercontent.com", "secret", "https://example.com/cb"); err != nil {
		t.Fatal(err)
	}
	for name, rec := range map[string]TokenRecord{
		"padded":          {ClientID: "  rec.apps.googleusercontent.com "},
		"feff padded":     {ClientID: "\uFEFFrec.apps.googleusercontent.com\uFEFF"},
		"whitespace only": {ClientID: "   "},
		"feff only":       {ClientID: "\uFEFF"},
		"empty":           {ClientID: ""},
	} {
		want := "rec.apps.googleusercontent.com"
		if name == "whitespace only" || name == "feff only" || name == "empty" {
			want = "cfg.apps.googleusercontent.com"
		}
		if got := pool.oauthClientID(rec); got != want {
			t.Errorf("%s: oauthClientID = %q, want %q", name, got, want)
		}
	}
}

// Round 27: a hand-edited service-account file whose
// client_email is padded/FEFF-padded/uppercase previously
// pooled under the normalized address while Google received
// the raw spelling as the JWT issuer — clean-looking but
// dead. The credential JSON handed to Google now carries the
// canonical address; other fields ride through untouched and
// an already-canonical file is byte-identical.
func TestCanonicalServiceAccountJSON(t *testing.T) {
	raw := `{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n","client_email":" \uFEFFSA@Example.com ","quota_project_id":"p","custom":12345678901234567890}`
	out, email, ok := canonicalServiceAccountJSON([]byte(raw), " \uFEFFSA@Example.com ")
	if !ok {
		t.Fatal("canonicalServiceAccountJSON rejected a padded/uppercase email")
	}
	if email != "sa@example.com" {
		t.Errorf("email = %q, want sa@example.com", email)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(out, &fields); err != nil {
		t.Fatal(err)
	}
	var gotEmail string
	if err := json.Unmarshal(fields["client_email"], &gotEmail); err != nil || gotEmail != "sa@example.com" {
		t.Errorf("rewritten client_email = %q (%v), want sa@example.com", gotEmail, err)
	}
	if string(fields["custom"]) != "12345678901234567890" {
		t.Errorf("unknown field mangled: %s", fields["custom"])
	}
	if !strings.Contains(string(fields["private_key"]), "BEGIN PRIVATE KEY") {
		t.Errorf("private_key mangled: %s", fields["private_key"])
	}

	canonical := `{"type":"service_account","client_email":"sa@example.com"}`
	out, email, ok = canonicalServiceAccountJSON([]byte(canonical), "sa@example.com")
	if !ok || email != "sa@example.com" || string(out) != canonical {
		t.Errorf("canonical file changed: ok=%v email=%q out=%s", ok, email, out)
	}

	for _, bad := range []string{"", "   ", "\uFEFF", "no-at-sign", "a b@example.com", "a\uFEFFb@example.com"} {
		if _, _, ok := canonicalServiceAccountJSON([]byte(canonical), bad); ok {
			t.Errorf("canonicalServiceAccountJSON(%q) ok = true, want false", bad)
		}
	}
}

// Round 27: account-email normalization strips FEFF like the
// panel's JS trim, so a FEFF-padded token-store key or SA
// address is the same account everywhere.
func TestNormalizeAccountEmailStripsFEFF(t *testing.T) {
	if got := NormalizeAccountEmail("\uFEFF User@Example.com \uFEFF"); got != "user@example.com" {
		t.Errorf("NormalizeAccountEmail = %q, want user@example.com", got)
	}
}
