package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"drivestash/internal/app/drive"
)

// Round 23 (Low) #6: backup import case-variant top-level keys
// collapsed silently. checkBackupRawKeys deduped the exact
// spelling, but struct field matching is case-insensitive, so
// {"config":..., "Config":...} passed and Decode kept only the
// last object; a lone "Config" was likewise accepted as
// "config". The raw checker now ASCII-folds top-level keys for
// duplicate detection (any two folding equal are refused) and
// refuses a non-exact spelling of a known field outright —
// export writes the exact names, so no real backup needs the
// variant. Inner map keys are not folded: case variants there
// are distinct entries.
func TestCheckBackupRawKeysCaseVariantTopLevel(t *testing.T) {
	cases := map[string]struct {
		body string
		want []string
	}{
		"config plus Config": {
			`{"version":1,"config":{},"Config":{},"tokens":{}}`,
			[]string{`"Config"`, `"config"`, "letter case", "case-insensitively", "import again"},
		},
		"Config plus config": {
			`{"version":1,"Config":{},"config":{},"tokens":{}}`,
			[]string{`"config"`, `"Config"`, "letter case", "import again"},
		},
		"VERSION plus version": {
			`{"version":1,"VERSION":1,"config":{},"tokens":{}}`,
			[]string{`"VERSION"`, `"version"`, "letter case", "import again"},
		},
		"tokens plus TOKENS": {
			`{"version":1,"config":{},"tokens":{},"TOKENS":{}}`,
			[]string{`"TOKENS"`, `"tokens"`, "letter case", "import again"},
		},
		"unknown case pair": {
			`{"version":1,"config":{},"tokens":{},"Extra":1,"extra":2}`,
			[]string{`"extra"`, `"Extra"`, "letter case", "import again"},
		},
		"Config alone": {
			`{"version":1,"Config":{},"tokens":{}}`,
			[]string{`"Config"`, "exact backup field name", `"config"`, "import again"},
		},
		"Service_Accounts alone": {
			`{"version":1,"config":{},"tokens":{},"Service_Accounts":{}}`,
			[]string{`"Service_Accounts"`, "exact backup field name", `"service_accounts"`, "import again"},
		},
		"step_up_Password alone": {
			`{"version":1,"config":{},"tokens":{},"step_up_Password":"x"}`,
			[]string{`"step_up_Password"`, "exact backup field name", `"step_up_password"`, "import again"},
		},
		// encoding/json folds ſ onto s, so this spelling would
		// decode as service_accounts despite differing in more
		// than ASCII case.
		"long s service_accounts alone": {
			`{"version":1,"config":{},"tokens":{},"ſervice_accounts":{}}`,
			[]string{"exact backup field name", `"service_accounts"`, "import again"},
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

func TestCheckBackupRawKeysCaseVariantNoOverRejection(t *testing.T) {
	ok := map[string]string{
		"plain exact fields":     `{"version":1,"exported_at":"x","warning":"x","config":{"secret_key":"x"},"tokens":{},"service_accounts":{},"warnings":[],"step_up_password":"x","step_up_totp":"x"}`,
		"unknown key alone":      `{"version":1,"config":{},"tokens":{},"Extra":1}`,
		"inner config case pair": `{"version":1,"config":{"Foo":1,"foo":2},"tokens":{}}`,
		"inner tokens case pair": `{"version":1,"config":{},"tokens":{"A@example.com":{},"a@example.com":{}}}`,
		"inner sa case pair":     `{"version":1,"config":{},"tokens":{},"service_accounts":{"SA.json":{},"sa.json":{}}}`,
		"escaped exact config":   `{"version":1,"c\u006fnfig":{},"tokens":{}}`,
	}
	for name, body := range ok {
		t.Run(name, func(t *testing.T) {
			if err := checkBackupRawKeys([]byte(body)); err != nil {
				t.Fatalf("checkBackupRawKeys(%q) = %v, want nil (Decode/validator decides)", body, err)
			}
		})
	}
}

func TestImportBackupRefusesCaseVariantTopLevelKeys(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)

	valid := validBackupJSON(t, nil, "")
	cases := map[string]struct {
		body string
		want string
	}{
		// Before the fold check this imported with Decode
		// keeping only the last "config" object.
		"config plus Config": {
			strings.TrimSuffix(valid, "}") + `,"Config":{}}`,
			"letter case",
		},
		"Config alone": {
			strings.Replace(valid, `"config":`, `"Config":`, 1),
			"exact backup field name",
		},
		// Unknown-key behavior is unchanged: still refused by
		// Decode's DisallowUnknownFields, not by the raw check.
		"unknown key": {
			strings.TrimSuffix(valid, "}") + `,"evil":1}`,
			"Backup file is not valid JSON.",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", tc.body))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("import: got %d (%s), want 400", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.want) {
				t.Fatalf("import refusal %q does not contain %q", rec.Body.String(), tc.want)
			}
		})
	}
	// Nothing was touched by any refusal.
	if cfg.SecretKey() != "353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a" {
		t.Fatalf("live secret changed by refused imports: %q", cfg.SecretKey())
	}

	// A normal backup with exact field names still imports.
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", valid))
	if rec.Code != http.StatusOK {
		t.Fatalf("normal import: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
}
