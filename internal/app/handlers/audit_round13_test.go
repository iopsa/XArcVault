package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 13 #1: the duplicate top-level key check used the key
// itself as its "found" sentinel (duplicateKey != ""), so a
// duplicated empty-string key — a legitimate key — slipped past
// and the map decode silently dropped one entry. The found state
// is now a separate bool flag.
func TestReadRawObjectRejectsDuplicateEmptyStringKey(t *testing.T) {
	write := func(t *testing.T, content string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "oauth_config.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	_, err := readRawObject(write(t, `{"":1,"":2}`))
	if !errors.Is(err, errDuplicateTopLevelKey) {
		t.Fatalf("duplicate empty-string key err = %v, want errDuplicateTopLevelKey", err)
	}
	if !strings.Contains(err.Error(), `decodes to ""`) ||
		!strings.Contains(err.Error(), "oauth_config.json") ||
		!strings.Contains(err.Error(), "export again") {
		t.Fatalf("refusal is not clear/actionable: %v", err)
	}
	// A duplicate empty key after other keys is caught too, and
	// does not mask a later duplicate either way.
	if _, err := readRawObject(write(t, `{"a":1,"":1,"":2}`)); !errors.Is(err, errDuplicateTopLevelKey) {
		t.Fatalf("later duplicate empty-string key err = %v, want errDuplicateTopLevelKey", err)
	}

	// No over-rejection: a single empty-string key reads fine.
	out, err := readRawObject(write(t, `{"":1,"a":2}`))
	if err != nil {
		t.Fatalf("single empty-string key: %v", err)
	}
	if string(out[""]) != "1" || len(out) != 2 {
		t.Fatalf("single empty-string key out = %v, want both entries", out)
	}
}

func TestExportBackupRefusesDuplicateEmptyStringConfigKey(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfigWithExtraKeys(t, `,"":1,"":2`)

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict {
		t.Fatalf("export with duplicate empty-string config key: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "duplicate_top_level_key") ||
		!strings.Contains(body, "oauth_config.json") ||
		!strings.Contains(body, "export again") {
		t.Fatalf("export refusal is not clear/actionable: %s", body)
	}
}

// Round 13 #2: an unpaired surrogate escape in a top-level key
// ("\ud800", "\udc00") is pure ASCII in the raw bytes, so the
// invalid-UTF-8 check could not see it, yet Go's JSON decoder
// repairs it to U+FFFD — renaming the entry on restore, or
// collapsing it with another key that also decodes to U+FFFD.
// The raw key escapes must be scanned and export refused clearly.
func TestReadRawObjectRejectsUnpairedSurrogateKey(t *testing.T) {
	write := func(t *testing.T, name, content string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	unpaired := map[string]string{
		"lone high surrogate":        `{"\ud800":1}`,
		"lone low surrogate":         `{"\udc00":1}`,
		"uppercase hex high":         `{"\uD800":1}`,
		"embedded high":              `{"extra\ud800":1}`,
		"high then plain char":       `{"\ud800x":1}`,
		"high then high":             `{"\ud800\ud800":1}`,
		"high then non-low escape":   `{"\ud800\u0041":1}`,
		"low then high":              `{"\udc00\ud800":1}`,
		"paired then lone low":       `{"\ud83d\ude00\udc00":1}`,
		"high then escaped slash u":  `{"\ud800\\udc00":1}`,
		"token account high":         `{"a\ud800@example.com":{}}`,
		"high at end of longer key":  `{"extra-extra\udbff":1}`,
		"low at start of longer key": `{"\udfffextra":1}`,
	}
	for name, content := range unpaired {
		t.Run(name, func(t *testing.T) {
			_, err := readRawObject(write(t, "oauth_config.json", content))
			if !errors.Is(err, errUnpairedSurrogateTopLevelKey) {
				t.Fatalf("readRawObject(%s) err = %v, want errUnpairedSurrogateTopLevelKey", content, err)
			}
			if !strings.Contains(err.Error(), "unpaired surrogate") ||
				!strings.Contains(err.Error(), "U+FFFD") ||
				!strings.Contains(err.Error(), "oauth_config.json") ||
				!strings.Contains(err.Error(), "rename") ||
				!strings.Contains(err.Error(), "export again") {
				t.Fatalf("refusal is not clear/actionable: %v", err)
			}
		})
	}
	// The refusal names the exact raw key token, escapes and all.
	_, err := readRawObject(write(t, "oauth_tokens.json", `{"extra\ud800":1}`))
	if err == nil || !strings.Contains(err.Error(), `"\ud800"`) && !strings.Contains(err.Error(), `"extra\ud800"`) {
		t.Fatalf("refusal does not identify the raw key: %v", err)
	}
	if !strings.Contains(err.Error(), "oauth_tokens.json") {
		t.Fatalf("refusal does not identify the file: %v", err)
	}

	// Keys that collapse through surrogate repair are reported
	// as the duplicate they are (the entry-dropping defect).
	for name, content := range map[string]string{
		"high vs low":            `{"\ud800":1,"\udc00":2}`,
		"high vs literal FFFD":   "{\"\\ud800\":1,\"\ufffd\":2}",
		"embedded high vs low":   `{"a\ud800":1,"a\udc00":2}`,
		"high vs invalid UTF-8":  "{\"\\ud800\":1,\"\xff\":2}",
		"duplicate surrogate":    `{"\ud800":1,"\ud800":2}`,
		"duplicate empty and hi": `{"":1,"":2,"\ud800":3}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := readRawObject(write(t, "oauth_config.json", content)); !errors.Is(err, errDuplicateTopLevelKey) {
				t.Fatalf("readRawObject(%q) err = %v, want errDuplicateTopLevelKey", content, err)
			}
		})
	}

	// No over-rejection: a well-formed surrogate pair decodes to
	// its astral character, an escaped backslash before a
	// literal "ud800" is not an escape at all, and ordinary
	// escapes are untouched.
	ok := map[string]struct {
		content string
		key     string
	}{
		"paired surrogate":       {`{"\ud83d\ude00":1}`, "\U0001F600"},
		"paired embedded":        {`{"a\ud83d\ude00b":1}`, "a\U0001F600b"},
		"escaped backslash":      {`{"\\ud800":1}`, `\ud800`},
		"escaped quote and u":    {`{"\"ud800":1}`, `"ud800`},
		"ordinary unicode":       {`{"caf\u00e9":1}`, "caf\u00e9"},
		"nested unpaired value":  {`{"a":{"\ud800":1}}`, "a"},
		"nested unpaired string": {`{"a":"\ud800"}`, "a"},
	}
	for name, tc := range ok {
		t.Run(name, func(t *testing.T) {
			out, err := readRawObject(write(t, "oauth_config.json", tc.content))
			if err != nil {
				t.Fatalf("readRawObject(%s): %v", tc.content, err)
			}
			if _, present := out[tc.key]; !present {
				t.Fatalf("readRawObject(%s) keys = %v, want key %q preserved", tc.content, out, tc.key)
			}
		})
	}
}

func TestExportBackupRefusesUnpairedSurrogateConfigKey(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfigWithExtraKeys(t, `,"extra\ud800":1`)

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict {
		t.Fatalf("export with unpaired-surrogate config key: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "unpaired_surrogate_top_level_key") ||
		!strings.Contains(body, "oauth_config.json") ||
		!strings.Contains(body, `\ud800`) ||
		!strings.Contains(body, "rename") ||
		!strings.Contains(body, "export again") {
		t.Fatalf("export refusal is not clear/actionable: %s", body)
	}
}

func TestExportBackupRefusesUnpairedSurrogateTokenKey(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	if err := os.WriteFile(tokensPath, []byte(`{"a\udc00@example.com":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict {
		t.Fatalf("export with unpaired-surrogate token key: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "unpaired_surrogate_top_level_key") ||
		!strings.Contains(body, "oauth_tokens.json") ||
		!strings.Contains(body, "export again") {
		t.Fatalf("export refusal is not clear/actionable: %s", body)
	}
}

// Round 13 #3: service-account filename folding used
// strings.ToLower, which is not full Unicode case folding: the
// final sigma, micro sign and long s stayed distinct from sigma,
// mu and s, so a pair differing only in one of those spellings
// passed validation/export and would restore one account over
// the other on a case-insensitive filesystem. The fold is now
// cases.Fold (x/text) plus NFC.
func TestServiceAccountFilenameCaseFoldingPairs(t *testing.T) {
	pairs := []struct {
		name string
		a, b string
	}{
		// Sigma: capital Σ (U+03A3) lowercases to σ (U+03C3),
		// but final sigma ς (U+03C2) lowercases to itself.
		{"capital sigma vs final sigma", "\u03a3.json", "\u03c2.json"},
		{"sigma vs final sigma", "\u03c3.json", "\u03c2.json"},
		{"capital sigma vs sigma", "\u03a3.json", "\u03c3.json"},
		// Micro sign µ (U+00B5) vs mu μ (U+03BC, lowercase of
		// Μ U+039C): each lowercases to itself / mu.
		{"micro sign vs mu", "\u00b5.json", "\u03bc.json"},
		{"micro sign vs capital mu", "\u00b5.json", "\u039c.json"},
		// Long s ſ (U+017F) lowercases to itself, not to s.
		{"long s vs s", "\u017f.json", "s.json"},
		{"long s vs capital S", "\u017f.json", "S.json"},
		// Embedded in a longer name, not just the whole stem.
		{"embedded final sigma", "sa-\u03c2.json", "sa-\u03a3.json"},
		{"embedded micro sign", "sa\u00b5.json", "sa\u03bc.json"},
		{"embedded long s", "pa\u017fs.json", "pass.json"},
	}
	sa := func(email string) json.RawMessage {
		return json.RawMessage(round11ServiceAccountJSON(email))
	}
	for _, pair := range pairs {
		t.Run(pair.name, func(t *testing.T) {
			if pair.a == pair.b {
				t.Fatalf("pair names must differ byte-for-byte: %q", pair.a)
			}
			if foldServiceAccountFilename(pair.a) != foldServiceAccountFilename(pair.b) {
				t.Fatalf("fold(%q) = %q, fold(%q) = %q; want one comparison form",
					pair.a, foldServiceAccountFilename(pair.a),
					pair.b, foldServiceAccountFilename(pair.b))
			}
			// Import validation rejects the pair.
			if err := validateServiceAccounts(map[string]json.RawMessage{
				pair.a: sa("a@example.com"),
				pair.b: sa("b@example.com"),
			}); err == nil {
				t.Fatalf("validateServiceAccounts accepted %q / %q pair", pair.a, pair.b)
			}
			// Export validation rejects the pair.
			if err := validateExportCredentialFilenames(map[string][]byte{
				pair.a: []byte(round11ServiceAccountJSON("a@example.com")),
				pair.b: []byte(round11ServiceAccountJSON("b@example.com")),
			}, nil); err == nil {
				t.Fatalf("validateExportCredentialFilenames accepted %q / %q pair", pair.a, pair.b)
			} else if !strings.Contains(err.Error(), "rename") {
				t.Fatalf("export rejection is not actionable: %v", err)
			}
			// No over-rejection: either spelling alone is valid.
			for _, name := range []string{pair.a, pair.b} {
				if err := validateServiceAccounts(map[string]json.RawMessage{
					name: sa("a@example.com"),
				}); err != nil {
					t.Fatalf("validateServiceAccounts rejected single %q: %v", name, err)
				}
			}
		})
	}
}

func TestServiceAccountCaseFoldingCollisionAndKeepSet(t *testing.T) {
	// A non-service-account file under the final-sigma spelling
	// collides with an incoming capital-sigma service account.
	dir := t.TempDir()
	writeCredentialsFile(t, dir, "\u03c2.json", `{"hello":1}`)
	name, err := serviceAccountCollision(dir, map[string][]byte{
		"\u03a3.json": []byte(round11ServiceAccountJSON("a@example.com")),
	})
	if err != nil || name != "\u03a3.json" {
		t.Fatalf("serviceAccountCollision(final-sigma non-SA vs capital-sigma SA) = %q, %v; want %q", name, err, "\u03a3.json")
	}
	if err := installServiceAccounts(dir, map[string][]byte{
		"\u03a3.json": []byte(round11ServiceAccountJSON("a@example.com")),
	}); err == nil {
		t.Fatal("installServiceAccounts overwrote case-folding-variant non-SA file")
	}

	// Keep-set: an existing long-s service account kept under
	// its plain-s spelling is replaced, leaving exactly one
	// file — never both spellings.
	dir = t.TempDir()
	writeCredentialsFile(t, dir, "\u017f.json", round11ServiceAccountJSON("a@example.com"))
	if err := installServiceAccounts(dir, map[string][]byte{
		"s.json": []byte(round11ServiceAccountJSON("b@example.com")),
	}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("credentials dir after variant install: %v entries, err %v; want exactly 1", len(entries), err)
	}
	data, err := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if err != nil || !strings.Contains(string(data), "b@example.com") {
		t.Fatalf("installed account = %q, %v; want the incoming b@example.com account", data, err)
	}
}

func TestExportBackupRejectsCaseFoldingVariantServiceAccounts(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// Micro sign vs mu: distinct files on Linux, one slot on a
	// case-insensitive filesystem.
	writeCredentialsFile(t, cfg.CredentialsDir(), "\u00b5.json", round11ServiceAccountJSON("a@example.com"))
	writeCredentialsFile(t, cfg.CredentialsDir(), "\u03bc.json", round11ServiceAccountJSON("b@example.com"))
	entries, err := os.ReadDir(cfg.CredentialsDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Skipf("filesystem cannot hold micro-sign and mu spellings as distinct files (%d entries)", len(entries))
	}

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict {
		t.Fatalf("export with micro/mu SA pair: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "invalid_credentials_filename") ||
		!strings.Contains(body, "rename") {
		t.Fatalf("export refusal is not clear/actionable: %s", body)
	}
}
