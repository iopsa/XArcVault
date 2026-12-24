package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"drivestash/internal/app/drive"
)

// Round 14 #1: the service-account suffix definition was
// inconsistent. The backup validator judged the ".json" suffix
// on the folded name, so "sa.jſon" (long s, U+017F, folds to s)
// was accepted and installed — but the pool, export and
// delete-staging scanners judged it with strings.ToLower, which
// leaves ſ untouched, so the installed account was invisible to
// all of them. Now the scanners share the folded candidate
// definition (drive.IsServiceAccountCandidateFilename), so a
// pre-existing variant file is always visible, and the import
// validator plus backup export reject the non-ASCII suffix
// variant with a rename instruction instead of installing or
// exporting it under a look-alike suffix.
func TestServiceAccountNonASCIISuffixRejectedAtValidateAndExport(t *testing.T) {
	sa := func(email string) json.RawMessage {
		return json.RawMessage(round11ServiceAccountJSON(email))
	}
	for _, name := range []string{
		"sa.j\u017fon",           // long s in the suffix
		"sa.J\u017fON",           // variant plus ASCII case
		"oauth_tokens.j\u017fon", // token-store slot, variant suffix
	} {
		err := validateServiceAccounts(map[string]json.RawMessage{name: sa("a@example.com")})
		if err == nil {
			t.Fatalf("validateServiceAccounts accepted non-ASCII suffix variant %q", name)
		}
		if !strings.Contains(err.Error(), "ASCII .json") ||
			!strings.Contains(err.Error(), "rename") ||
			!strings.Contains(err.Error(), name) {
			t.Fatalf("validator refusal for %q is not clear/actionable: %v", name, err)
		}
		err = validateExportCredentialFilenames(map[string][]byte{
			name: []byte(round11ServiceAccountJSON("a@example.com")),
		}, nil)
		if err == nil {
			t.Fatalf("validateExportCredentialFilenames accepted non-ASCII suffix variant %q", name)
		}
		if !strings.Contains(err.Error(), "ASCII .json") ||
			!strings.Contains(err.Error(), "rename") ||
			!strings.Contains(err.Error(), "export again") {
			t.Fatalf("export refusal for %q is not clear/actionable: %v", name, err)
		}
	}
	// No over-rejection: ASCII suffix in any letter case, and a
	// non-ASCII stem (long s included) with an ASCII suffix,
	// stay valid — only the suffix must be ASCII.
	for _, name := range []string{"sa.json", "sa.JSON", "sa.Json", "\u017f.json", "sa-\u017f.json"} {
		if err := validateServiceAccounts(map[string]json.RawMessage{name: sa("a@example.com")}); err != nil {
			t.Fatalf("validateServiceAccounts rejected %q: %v", name, err)
		}
		if err := validateExportCredentialFilenames(map[string][]byte{
			name: []byte(round11ServiceAccountJSON("a@example.com")),
		}, nil); err != nil {
			t.Fatalf("validateExportCredentialFilenames rejected %q: %v", name, err)
		}
	}
}

func TestServiceAccountNonASCIISuffixVisibleToScanners(t *testing.T) {
	// Export/import scanner: the variant SA is found (so export
	// can refuse it by name instead of silently omitting it), a
	// variant non-SA is reported skipped, and the token store's
	// folded slot is never a candidate.
	dir := t.TempDir()
	writeCredentialsFile(t, dir, "sa.j\u017fon", round11ServiceAccountJSON("a@example.com"))
	writeCredentialsFile(t, dir, "notes.j\u017fon", `{"hello":1}`)
	writeCredentialsFile(t, dir, "oauth_token\u017f.json", round11ServiceAccountJSON("b@example.com"))
	writeCredentialsFile(t, dir, "oauth_tokens.j\u017fon", round11ServiceAccountJSON("c@example.com"))
	files, skipped, err := readServiceAccounts(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatalf("readServiceAccounts files = %v, want only sa.jſon", files)
	}
	if _, ok := files["sa.j\u017fon"]; !ok {
		t.Fatalf("readServiceAccounts did not see sa.jſon: %v", files)
	}
	if len(skipped) != 1 || skipped[0] != "notes.j\u017fon" {
		t.Fatalf("readServiceAccounts skipped = %v, want [notes.jſon]", skipped)
	}

	// Delete staging sees the variant file for its account.
	dir = t.TempDir()
	writeCredentialsFile(t, dir, "sa.j\u017fon", round11ServiceAccountJSON("a@example.com"))
	staged, err := stageServiceAccountsForDelete(dir, "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(staged) != 1 {
		t.Fatalf("stageServiceAccountsForDelete staged %d files, want the sa.jſon account", len(staged))
	}
	if _, err := os.Stat(filepath.Join(dir, "sa.j\u017fon")); !os.IsNotExist(err) {
		t.Fatalf("sa.jſon still in place after staging: %v", err)
	}

	// Install replaces a pre-existing variant spelling instead
	// of leaving it behind as an invisible duplicate, and the
	// internal install path itself can still write the variant
	// name back (import rollback restoring previous bytes).
	dir = t.TempDir()
	writeCredentialsFile(t, dir, "sa.j\u017fon", round11ServiceAccountJSON("a@example.com"))
	if err := installServiceAccounts(dir, map[string][]byte{
		"sa.json": []byte(round11ServiceAccountJSON("b@example.com")),
	}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "sa.json" {
		t.Fatalf("credentials after variant replace = %v, %v; want exactly [sa.json]", entries, err)
	}
	if err := installServiceAccounts(dir, map[string][]byte{
		"sa.j\u017fon": []byte(round11ServiceAccountJSON("a@example.com")),
	}); err != nil {
		t.Fatal(err)
	}
	entries, err = os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "sa.j\u017fon" {
		t.Fatalf("credentials after rollback-style variant install = %v, %v; want exactly [sa.jſon]", entries, err)
	}
}

func TestPoolLoadsNonASCIISuffixServiceAccount(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// A pre-existing variant-suffix account (installed by the
	// old validator, or placed by hand) must pool, not vanish.
	writeCredentialsFile(t, cfg.CredentialsDir(), "sa.j\u017fon",
		round10ServiceAccountJSON(t, "a@example.com"))
	pool := drive.NewPool(cfg)
	if err := pool.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, email := range pool.Emails() {
		if email == "a@example.com" {
			found = true
		}
	}
	if !found {
		t.Fatalf("pool = %v, want a@example.com from sa.jſon", pool.Emails())
	}
}

func TestExportBackupRefusesNonASCIISuffixServiceAccount(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	writeCredentialsFile(t, cfg.CredentialsDir(), "sa.j\u017fon",
		round11ServiceAccountJSON("a@example.com"))

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict {
		t.Fatalf("export with sa.jſon service account: got %d (%s), want 409 (not a silent omission)",
			rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "invalid_credentials_filename") ||
		!strings.Contains(body, "ASCII .json") ||
		!strings.Contains(body, "rename") ||
		!strings.Contains(body, "export again") {
		t.Fatalf("export refusal is not clear/actionable: %s", body)
	}
}

func TestImportBackupRefusesNonASCIISuffixServiceAccount(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	body := validBackupJSON(t, nil, "")
	body = strings.TrimSuffix(body, "}") +
		`,"service_accounts":{"sa.j` + "\u017f" + `on":` +
		round11ServiceAccountJSON("a@example.com") + `}}`

	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("import with sa.jſon service account: got %d (%s), want 400",
			rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "ASCII .json") ||
		!strings.Contains(rec.Body.String(), "rename") {
		t.Fatalf("import refusal is not clear/actionable: %s", rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(cfg.CredentialsDir(), "sa.j\u017fon")); !os.IsNotExist(err) {
		t.Fatalf("variant service account was installed despite refusal: %v", err)
	}
	if cfg.SecretKey() != "353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a" {
		t.Fatalf("live secret changed by refused import: %q", cfg.SecretKey())
	}
}

// Round 14 #2: backup import decoded the uploaded file straight
// into the struct of maps, so duplicate keys — and keys that
// collapse or rename through U+FFFD repair (invalid UTF-8,
// unpaired surrogate escapes) — at the top level and inside
// config/tokens/service_accounts silently dropped or renamed an
// entry while the surviving set still validated. The raw bytes
// are now checked before Decode, mirroring the export check.
func TestCheckBackupRawKeysRefusesCollapsingKeys(t *testing.T) {
	cases := map[string]struct {
		body string
		want []string
	}{
		"duplicate top version": {
			`{"version":1,"version":1,"config":{},"tokens":{}}`,
			[]string{"top-level", `"version"`, "duplicated", "import again"},
		},
		"duplicate top config escaped spelling": {
			`{"version":1,"config":{},"c\u006fnfig":{},"tokens":{}}`,
			[]string{"top-level", `"config"`, "duplicated"},
		},
		"duplicate top empty key": {
			`{"version":1,"":1,"":2,"config":{},"tokens":{}}`,
			[]string{"top-level", `""`, "duplicated"},
		},
		"duplicate top step-up": {
			`{"version":1,"config":{},"tokens":{},"step_up_password":"a","step_up_password":"b"}`,
			[]string{"top-level", `"step_up_password"`, "duplicated"},
		},
		"top surrogate collapse": {
			`{"version":1,"config":{},"tokens":{},"` + `\ud800` + `":1,"` + `\udc00` + `":2}`,
			[]string{"top-level", "duplicated", "U+FFFD"},
		},
		"top lone surrogate": {
			`{"version":1,"config":{},"tokens":{},"extra` + `\ud800` + `":1}`,
			[]string{"top-level", `\ud800`, "unpaired surrogate", "rename", "import again"},
		},
		"top invalid utf8": {
			"{\"version\":1,\"config\":{},\"tokens\":{},\"extra\xff\":1}",
			[]string{"top-level", "not valid UTF-8", "rename", "import again"},
		},
		"duplicate config key": {
			`{"version":1,"config":{"secret_key":"a","secret_key":"b"},"tokens":{}}`,
			[]string{`"config" object`, `"secret_key"`, "duplicated"},
		},
		"duplicate config key escaped spelling": {
			`{"version":1,"config":{"secret_key":"a","secret\u005fkey":"b"},"tokens":{}}`,
			[]string{`"config" object`, `"secret_key"`, "duplicated"},
		},
		"config surrogate key": {
			`{"version":1,"config":{"extra` + `\ud800` + `":1},"tokens":{}}`,
			[]string{`"config" object`, `\ud800`, "unpaired surrogate"},
		},
		"config invalid utf8 key": {
			"{\"version\":1,\"config\":{\"extra\xff\":1},\"tokens\":{}}",
			[]string{`"config" object`, "not valid UTF-8"},
		},
		"config collapse invalid vs surrogate": {
			"{\"version\":1,\"config\":{\"extra\xff\":1,\"extra\\ud800\":2},\"tokens\":{}}",
			[]string{`"config" object`, "duplicated"},
		},
		"duplicate tokens key": {
			`{"version":1,"config":{},"tokens":{"a@example.com":{},"a@example.com":{}}}`,
			[]string{`"tokens" object`, `"a@example.com"`, "duplicated"},
		},
		"tokens surrogate key": {
			`{"version":1,"config":{},"tokens":{"a` + `\udc00` + `@example.com":{}}}`,
			[]string{`"tokens" object`, `\udc00`, "unpaired surrogate"},
		},
		"tokens invalid utf8 key": {
			"{\"version\":1,\"config\":{},\"tokens\":{\"a\xff@example.com\":{}}}",
			[]string{`"tokens" object`, "not valid UTF-8"},
		},
		"duplicate service_accounts key": {
			`{"version":1,"config":{},"tokens":{},"service_accounts":{"sa.json":{},"sa.json":{}}}`,
			[]string{`"service_accounts" object`, `"sa.json"`, "duplicated"},
		},
		"service_accounts surrogate key": {
			`{"version":1,"config":{},"tokens":{},"service_accounts":{"sa` + `\ud800` + `.json":{}}}`,
			[]string{`"service_accounts" object`, `\ud800`, "unpaired surrogate"},
		},
		"service_accounts invalid utf8 key": {
			"{\"version\":1,\"config\":{},\"tokens\":{},\"service_accounts\":{\"sa\xff.json\":{}}}",
			[]string{`"service_accounts" object`, "not valid UTF-8"},
		},
		"service_accounts collapse surrogate vs literal fffd": {
			"{\"version\":1,\"config\":{},\"tokens\":{},\"service_accounts\":{\"sa\\ud800.json\":{},\"sa\ufffd.json\":{}}}",
			[]string{`"service_accounts" object`, "duplicated"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := checkBackupRawKeys([]byte(tc.body))
			if err == nil {
				t.Fatalf("checkBackupRawKeys(%q) = nil, want refusal", tc.body)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("refusal %q does not contain %q", err.Error(), want)
				}
			}
		})
	}
}

func TestCheckBackupRawKeysNoOverRejection(t *testing.T) {
	ok := map[string]string{
		"plain":                     `{"version":1,"config":{"secret_key":"x"},"tokens":{"a@example.com":{}},"service_accounts":{"sa.json":{}}}`,
		"paired surrogate config":   `{"version":1,"config":{"` + `\ud83d\ude00` + `":1},"tokens":{}}`,
		"escaped backslash config":  `{"version":1,"config":{"\\ud800":1},"tokens":{}}`,
		"literal fffd config":       "{\"version\":1,\"config\":{\"\ufffd\":1},\"tokens\":{}}",
		"same key in config+tokens": `{"version":1,"config":{"a@example.com":1},"tokens":{"a@example.com":{}}}`,
		// Round 24: duplicate/rename keys inside a token record
		// or service-account credential are now refused (secret
		// shadows), so the former "nested duplicate in token" /
		// "nested surrogate in sa" ok cases moved to the round 24
		// refusal tests. Round 25 likewise refuses duplicate/
		// renamed jti keys inside "revoked_jtis" (the former
		// "nested duplicate in config" ok case), covered by the
		// round 25 refusal tests.
		"config null":             `{"version":1,"config":null,"tokens":{}}`,
		"tokens array shape":      `{"version":1,"config":{},"tokens":[]}`,
		"service_accounts string": `{"version":1,"config":{},"tokens":{},"service_accounts":"x"}`,
		"warnings array":          `{"version":1,"config":{},"tokens":{},"warnings":["a","a"]}`,
		"malformed":               `{nope`,
		"not an object":           `[1,2]`,
		"empty":                   ``,
		"trailing garbage":        `{"version":1,"config":{},"tokens":{}} garbage`,
	}
	for name, body := range ok {
		t.Run(name, func(t *testing.T) {
			if err := checkBackupRawKeys([]byte(body)); err != nil {
				t.Fatalf("checkBackupRawKeys(%q) = %v, want nil (Decode/validator decides)", body, err)
			}
		})
	}
}

func TestImportBackupRefusesRawCollapsingKeys(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	configBefore, err := os.ReadFile(cfg.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}

	valid := validBackupJSON(t, nil, "")
	cases := map[string]struct {
		body string
		want string
	}{
		// Each of these imported successfully (or validated the
		// surviving entry) before the raw check: Decode kept
		// only the last duplicate / repaired key.
		"duplicate top version": {
			strings.TrimSuffix(valid, "}") + `,"version":1}`,
			"duplicated",
		},
		"duplicate config secret_key": {
			strings.Replace(valid, `"secret_key":`,
				`"secret_key":"shadow-secret-key-0123456789abcd","secret_key":`, 1),
			`\"config\" object`,
		},
		"config surrogate key": {
			strings.Replace(valid, `,"session_version"`,
				`,"extra`+`\ud800`+`":1,"session_version"`, 1),
			"unpaired surrogate",
		},
		"duplicate service_accounts": {
			strings.TrimSuffix(valid, "}") + `,"service_accounts":{"sa.json":` +
				round11ServiceAccountJSON("a@example.com") + `,"sa.json":` +
				round11ServiceAccountJSON("b@example.com") + `}}`,
			`\"service_accounts\" object`,
		},
		"tokens invalid utf8 key": {
			validBackupJSON(t, nil, "{\"a\xff@example.com\":{}}"),
			"not valid UTF-8",
		},
		"duplicate tokens key": {
			validBackupJSON(t, nil, `{"a@example.com":{},"a@example.com":{}}`),
			`\"tokens\" object`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", tc.body))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("import: got %d (%s), want 400", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.want) ||
				!strings.Contains(rec.Body.String(), "import again") {
				t.Fatalf("import refusal is not clear/actionable: %s", rec.Body.String())
			}
		})
	}
	// Nothing was touched by any refusal.
	if cfg.SecretKey() != "353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a" {
		t.Fatalf("live secret changed by refused imports: %q", cfg.SecretKey())
	}
	configAfter, err := os.ReadFile(cfg.ConfigPath())
	if err != nil || string(configAfter) != string(configBefore) {
		t.Fatalf("live config file changed by refused imports: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfg.CredentialsDir(), "sa.json")); !os.IsNotExist(err) {
		t.Fatalf("service account installed by refused import: %v", err)
	}
}
