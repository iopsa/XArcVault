package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xarchive/internal/app/crypto"
	"xarchive/internal/app/drive"
)

// Round 24 (Low) #1: case-variant/duplicate secret keys inside a
// token record (likewise the config object and a service-account
// credential) bypassed the plaintext check and persisted.
// checkBackupRawKeys descended into "tokens" only for the account
// keys and skipped each record whole; validation struct-decodes
// the record case-insensitively, keeping only the last fold-equal
// key, so {"Refresh_Token":"<plaintext>",
// "refresh_token":"enc:v1:<valid>"} (or the exact duplicate
// plaintext-first) validated as encrypted, was installed
// verbatim, and TokenRecord's Extra preservation kept the
// plaintext through rewrites and re-exports. The raw checker now
// descends into token records, service-account credentials and
// the config object, refusing exact duplicates and any non-exact
// fold of a known field for that level; genuinely unknown keys
// stay allowed (forward compatibility).
func TestCheckBackupRawKeysInnerSecretShadows(t *testing.T) {
	cases := map[string]struct {
		body string
		want []string
	}{
		"token Refresh_Token shadow": {
			`{"version":1,"config":{},"tokens":{"a@example.com":{"Refresh_Token":"plain","refresh_token":"enc:v1:x","scopes":[]}}}`,
			[]string{`token record for "a@example.com"`, `"Refresh_Token"`, "exact token record field name", `"refresh_token"`, "plaintext secret", "import again"},
		},
		"token refresh_token exact duplicate plaintext first": {
			`{"version":1,"config":{},"tokens":{"a@example.com":{"refresh_token":"plain","refresh_token":"enc:v1:x","scopes":[]}}}`,
			[]string{`token record for "a@example.com"`, `"refresh_token"`, "duplicated", "import again"},
		},
		"token Token shadow": {
			`{"version":1,"config":{},"tokens":{"a@example.com":{"Token":"plain","token":"enc:v1:x","refresh_token":"enc:v1:y"}}}`,
			[]string{`"Token"`, "exact token record field name", `"token"`, "import again"},
		},
		"token TOKEN alone": {
			`{"version":1,"config":{},"tokens":{"a@example.com":{"TOKEN":"plain","refresh_token":"enc:v1:y"}}}`,
			[]string{`"TOKEN"`, "exact token record field name", `"token"`, "import again"},
		},
		"token Client_Secret shadow": {
			`{"version":1,"config":{},"tokens":{"a@example.com":{"Client_Secret":"plain","client_secret":"enc:v1:x","refresh_token":"enc:v1:y"}}}`,
			[]string{`"Client_Secret"`, "exact token record field name", `"client_secret"`, "import again"},
		},
		"token client_secret exact duplicate": {
			`{"version":1,"config":{},"tokens":{"a@example.com":{"client_secret":"plain","client_secret":"enc:v1:x","refresh_token":"enc:v1:y"}}}`,
			[]string{`"client_secret"`, "duplicated", "import again"},
		},
		// encoding/json folds ſ onto s, so this spelling would
		// decode as refresh_token despite differing in more than
		// ASCII case.
		"token long s refresh_token": {
			"{\"version\":1,\"config\":{},\"tokens\":{\"a@example.com\":{\"refreſh_token\":\"plain\",\"refresh_token\":\"enc:v1:y\"}}}",
			[]string{"exact token record field name", `"refresh_token"`, "import again"},
		},
		"config Client_Secret shadow": {
			`{"version":1,"config":{"Client_Secret":"plain","client_secret":"enc:v1:x"},"tokens":{}}`,
			[]string{`"config" object`, `"Client_Secret"`, "exact config field name", `"client_secret"`, "plaintext secret", "import again"},
		},
		"config Secret_Key alone": {
			`{"version":1,"config":{"Secret_Key":"x"},"tokens":{}}`,
			[]string{`"Secret_Key"`, "exact config field name", `"secret_key"`, "import again"},
		},
		"config client_secret exact duplicate": {
			`{"version":1,"config":{"client_secret":"plain","client_secret":"enc:v1:x"},"tokens":{}}`,
			[]string{`"config" object`, `"client_secret"`, "duplicated", "import again"},
		},
		"config SESSION_VERSION shadow": {
			`{"version":1,"config":{"SESSION_VERSION":1,"session_version":2},"tokens":{}}`,
			[]string{`"SESSION_VERSION"`, "exact config field name", `"session_version"`, "import again"},
		},
		"sa Private_Key shadow": {
			`{"version":1,"config":{},"tokens":{},"service_accounts":{"sa.json":{"type":"service_account","Private_Key":"plain","private_key":"-----BEGIN PRIVATE KEY-----","client_email":"sa@example.com"}}}`,
			[]string{`service account "sa.json"`, `"Private_Key"`, "exact service account field name", `"private_key"`, "import again"},
		},
		"sa private_key exact duplicate": {
			`{"version":1,"config":{},"tokens":{},"service_accounts":{"sa.json":{"type":"service_account","private_key":"plain","private_key":"-----BEGIN PRIVATE KEY-----","client_email":"sa@example.com"}}}`,
			[]string{`service account "sa.json"`, `"private_key"`, "duplicated", "import again"},
		},
		"sa Type alone": {
			`{"version":1,"config":{},"tokens":{},"service_accounts":{"sa.json":{"Type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----","client_email":"sa@example.com"}}}`,
			[]string{`"Type"`, "exact service account field name", `"type"`, "import again"},
		},
		"sa Client_Email shadow": {
			`{"version":1,"config":{},"tokens":{},"service_accounts":{"sa.json":{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----","Client_Email":"sa@example.com","client_email":"sa@example.com"}}}`,
			[]string{`"Client_Email"`, "exact service account field name", `"client_email"`, "import again"},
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
			// Only key names appear in refusals, never values.
			if strings.Contains(err.Error(), "plain") && !strings.Contains(err.Error(), "plaintext") {
				t.Fatalf("refusal leaks a value: %q", err.Error())
			}
		})
	}
}

func TestCheckBackupRawKeysInnerNoOverRejection(t *testing.T) {
	ok := map[string]string{
		"exact token record":       `{"version":1,"config":{},"tokens":{"a@example.com":{"token":"enc:v1:x","refresh_token":"enc:v1:y","token_uri":"https://oauth2.googleapis.com/token","client_id":"x.apps.googleusercontent.com","client_secret":"enc:v1:z","scopes":["https://www.googleapis.com/auth/drive"]}}}`,
		"unknown token keys":       `{"version":1,"config":{},"tokens":{"a@example.com":{"refresh_token":"enc:v1:y","future_field":1,"Future_Field":2}}}`,
		"unknown config keys":      `{"version":1,"config":{"secret_key":"x","future_setting":1,"Future_Setting":2},"tokens":{}}`,
		"exact config keys":        `{"version":1,"config":{"secret_key":"x","token_encryption_key":"y","admin_domain_only":true,"session_version":1,"totp_last_counter":2,"account_storage_cap_bytes":3,"revoked_jtis":{}},"tokens":{}}`,
		"standard service account": `{"version":1,"config":{},"tokens":{},"service_accounts":{"sa.json":{"type":"service_account","project_id":"p","private_key_id":"kid","private_key":"-----BEGIN PRIVATE KEY-----","client_email":"sa@example.com","client_id":"123","auth_uri":"https://accounts.google.com/o/oauth2/auth","token_uri":"https://oauth2.googleapis.com/token","auth_provider_x509_cert_url":"https://www.googleapis.com/oauth2/v1/certs","client_x509_cert_url":"https://www.googleapis.com/robot/v1/metadata/x509/sa","universe_domain":"googleapis.com"}}}`,
		"unknown sa keys":          `{"version":1,"config":{},"tokens":{},"service_accounts":{"sa.json":{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----","client_email":"sa@example.com","future_field":1,"Future_Field":2}}}`,
		// Shape errors stay Decode/validation's to report.
		"non-object record": `{"version":1,"config":{},"tokens":{"a@example.com":42}}`,
		"non-object sa":     `{"version":1,"config":{},"tokens":{},"service_accounts":{"sa.json":42}}`,
		"non-object config": `{"version":1,"config":42,"tokens":{}}`,
		"non-object tokens": `{"version":1,"config":{},"tokens":42}`,
	}
	for name, body := range ok {
		t.Run(name, func(t *testing.T) {
			if err := checkBackupRawKeys([]byte(body)); err != nil {
				t.Fatalf("checkBackupRawKeys(%q) = %v, want nil (Decode/validator decides)", body, err)
			}
		})
	}
}

func TestImportBackupRefusesInnerSecretShadows(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)

	// Secrets sealed under validBackupJSON's backup token key.
	aead, err := crypto.NewSecretAEAD("backup-token-key-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	enc := func(plain string) string {
		sealed, err := crypto.EncryptSecret(aead, plain)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	encRefresh := enc("refresh-token-value")
	encSecret := enc("client-secret-value")
	scope := `"scopes":["https://www.googleapis.com/auth/drive"]`

	cases := map[string]struct {
		body string
		want string
	}{
		// Before the inner check this imported: validation saw
		// only the encrypted refresh_token, and the plaintext
		// Refresh_Token was installed and preserved in Extra.
		"token Refresh_Token plaintext shadow": {
			validBackupJSON(t, nil, `{"a@example.com":{"Refresh_Token":"plain-refresh","refresh_token":"`+encRefresh+`",`+scope+`}}`),
			"exact token record field name",
		},
		"token refresh_token exact duplicate plaintext first": {
			validBackupJSON(t, nil, `{"a@example.com":{"refresh_token":"plain-refresh","refresh_token":"`+encRefresh+`",`+scope+`}}`),
			"duplicated",
		},
		"token Token plaintext shadow": {
			validBackupJSON(t, nil, `{"a@example.com":{"Token":"plain-access","token":"`+enc("access-token-value")+`","refresh_token":"`+encRefresh+`",`+scope+`}}`),
			"exact token record field name",
		},
		"config Client_Secret plaintext shadow": {
			strings.Replace(
				validBackupJSON(t, map[string]interface{}{"client_secret": encSecret}, ""),
				`"config":{`, `"config":{"Client_Secret":"plain-secret",`, 1),
			"exact config field name",
		},
		"sa private_key exact duplicate": {
			strings.TrimSuffix(validBackupJSON(t, nil, ""), "}") +
				`,"service_accounts":{"sa.json":{"type":"service_account","private_key":"plain","private_key":"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n","client_email":"sa@example.com"}}}`,
			"duplicated",
		},
		"sa Private_Key shadow": {
			strings.TrimSuffix(validBackupJSON(t, nil, ""), "}") +
				`,"service_accounts":{"sa.json":{"type":"service_account","Private_Key":"plain","private_key":"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n","client_email":"sa@example.com"}}}`,
			"exact service account field name",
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
			if strings.Contains(rec.Body.String(), "plain-refresh") ||
				strings.Contains(rec.Body.String(), "plain-secret") ||
				strings.Contains(rec.Body.String(), "plain-access") {
				t.Fatalf("import refusal leaks a secret value: %q", rec.Body.String())
			}
		})
	}
	// Nothing was touched by any refusal.
	if cfg.SecretKey() != "test-secret-key-0123456789abcdef" {
		t.Fatalf("live secret changed by refused imports: %q", cfg.SecretKey())
	}
	if _, err := os.Stat(filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")); !os.IsNotExist(err) {
		t.Fatalf("token store installed by a refused import: %v", err)
	}

	// A normal backup — including genuinely unknown distinct
	// keys at every level and a standard service account — still
	// imports, and the unknown keys are preserved.
	body := strings.TrimSuffix(validBackupJSON(t,
		map[string]interface{}{"future_setting": "kept"},
		`{"a@example.com":{"refresh_token":"`+encRefresh+`",`+scope+`,"future_field":"kept","Future_Field":"also-kept"}}`), "}") +
		`,"service_accounts":{"sa.json":{"type":"service_account","project_id":"p","private_key":"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n","client_email":"sa@example.com","token_uri":"https://oauth2.googleapis.com/token","future_field":"kept"}}}`
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("normal import: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	tokens, err := os.ReadFile(filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json"))
	if err != nil || !strings.Contains(string(tokens), "future_field") ||
		!strings.Contains(string(tokens), "Future_Field") {
		t.Fatalf("unknown token keys not preserved: %v %s", err, tokens)
	}
	configData, err := os.ReadFile(cfg.ConfigPath())
	if err != nil || !strings.Contains(string(configData), "future_setting") {
		t.Fatalf("unknown config key not preserved: %v %s", err, configData)
	}
	sa, err := os.ReadFile(filepath.Join(cfg.CredentialsDir(), "sa.json"))
	if err != nil || !strings.Contains(string(sa), "future_field") {
		t.Fatalf("service account not installed with unknown key: %v %s", err, sa)
	}
}

// Export must not hand out a backup import would refuse: a stored
// record carrying a shadow key travels verbatim into the export,
// so validateExportRoundTrip runs the same raw-key check on the
// exact bytes.
func TestValidateExportRoundTripRefusesInnerSecretShadow(t *testing.T) {
	aead, err := crypto.NewSecretAEAD("backup-token-key-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	encRefresh, err := crypto.EncryptSecret(aead, "refresh-token-value")
	if err != nil {
		t.Fatal(err)
	}
	scope := `"scopes":["https://www.googleapis.com/auth/drive"]`

	var backup backupFile
	if err := json.Unmarshal([]byte(validBackupJSON(t, nil,
		`{"a@example.com":{"Refresh_Token":"plain-refresh","refresh_token":"`+encRefresh+`",`+scope+`}}`)), &backup); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(backup)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateExportRoundTrip(&backup, data); err == nil ||
		!strings.Contains(err.Error(), `"Refresh_Token"`) {
		t.Fatalf("validateExportRoundTrip(shadow) = %v, want Refresh_Token refusal", err)
	}

	// Unknown distinct keys round-trip fine.
	if err := json.Unmarshal([]byte(validBackupJSON(t, nil,
		`{"a@example.com":{"refresh_token":"`+encRefresh+`",`+scope+`,"future_field":"kept"}}`)), &backup); err != nil {
		t.Fatal(err)
	}
	data, err = json.Marshal(backup)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateExportRoundTrip(&backup, data); err != nil {
		t.Fatalf("validateExportRoundTrip(unknown key) = %v, want nil", err)
	}
}
