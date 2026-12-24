package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
)

// Round 27 (Low) #1: settings accepted any non-empty client_id
// (length only) while the wizard and backup import/export
// required the Google suffix — a garbage ID saved in Settings
// was sent to Google verbatim and later refused at export.
// Settings now applies the shared shape check; empty still
// clears, and change detection/step-up are unchanged (a real
// change needs proof, a normalized-equal resubmit does not).
func TestSettingsClientIDShapeValidated(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	post := func(extra string, stepUp bool) *httptest.ResponseRecorder {
		body := `{"root_folder_id":"abc","account_storage_cap_gib":"13","admin_username":"admin","settings_version":"` +
			cfg.SettingsVersion() + `"` + extra + `}`
		req := httptest.NewRequest("POST", "/api/admin/settings", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if stepUp {
			req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
		}
		rec := httptest.NewRecorder()
		UpdateSettings(cfg, pool).ServeHTTP(rec, req)
		return rec
	}

	if rec := post(`,"client_id":"garbage"`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("garbage client_id: got %d (%s), want 400", rec.Code, rec.Body.String())
	}
	if cfg.ClientID() != "" {
		t.Fatalf("garbage client_id stored: %q", cfg.ClientID())
	}
	// Valid change still requires step-up; with proof it saves.
	if rec := post(`,"client_id":"x.apps.googleusercontent.com"`, false); rec.Code != http.StatusForbidden {
		t.Fatalf("valid client_id change without step-up: got %d (%s), want 403", rec.Code, rec.Body.String())
	}
	if rec := post(`,"client_id":"x.apps.googleusercontent.com"`, true); rec.Code != http.StatusOK {
		t.Fatalf("valid client_id with step-up: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.ClientID() != "x.apps.googleusercontent.com" {
		t.Fatalf("stored client_id = %q", cfg.ClientID())
	}
	// Normalized-equal resubmits (plain, whitespace- and
	// FEFF-padded) are no-change saves: no step-up demanded.
	for _, extra := range []string{
		`,"client_id":"x.apps.googleusercontent.com"`,
		`,"client_id":" x.apps.googleusercontent.com "`,
		",\"client_id\":\"\uFEFFx.apps.googleusercontent.com\uFEFF\"",
	} {
		if rec := post(extra, false); rec.Code != http.StatusOK {
			t.Fatalf("no-change resubmit %s: got %d (%s), want 200", extra, rec.Code, rec.Body.String())
		}
	}
	// Empty clears — a change, so step-up applies — and a
	// FEFF-only value is empty after normalization.
	if rec := post(`,"client_id":""`, false); rec.Code != http.StatusForbidden {
		t.Fatalf("clear client_id without step-up: got %d, want 403", rec.Code)
	}
	if rec := post(`,"client_id":""`, true); rec.Code != http.StatusOK {
		t.Fatalf("clear client_id with step-up: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.ClientID() != "" {
		t.Fatalf("client_id not cleared: %q", cfg.ClientID())
	}
	if rec := post(",\"client_id\":\"\uFEFF\"", false); rec.Code != http.StatusOK {
		t.Fatalf("FEFF-only client_id no-change save: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
}

// Round 27 #4 (settings write path): FEFF-padded identifier
// fields normalize like the panel's JS trim; internal FEFF is
// rejected by each field's charset.
func TestSettingsFEFFIdentifiers(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/admin/settings", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
		rec := httptest.NewRecorder()
		UpdateSettings(cfg, pool).ServeHTTP(rec, req)
		return rec
	}
	body := fmt.Sprintf(`{"root_folder_id":"\ufeffroot-id\ufeff","primary_download_account":"\ufeffUser@Example.com\ufeff","account_storage_cap_gib":"13","admin_username":"\ufeffboss\ufeff","client_id":"\ufeffx.apps.googleusercontent.com\ufeff","redirect_uri":"\ufeffhttps://example.com/cb\ufeff","backend_url":"\ufeffhttps://api.example.com\ufeff","settings_version":%q}`, cfg.SettingsVersion())
	if rec := post(body); rec.Code != http.StatusOK {
		t.Fatalf("FEFF-padded settings save: got %d (%s)", rec.Code, rec.Body.String())
	}
	// admin_username is ignored (password-only login): the
	// stored value stays whatever it was.
	if cfg.AdminUsername() != "admin" || cfg.RootFolderID() != "root-id" ||
		cfg.PrimaryDownloadAccount() != "user@example.com" ||
		cfg.ClientID() != "x.apps.googleusercontent.com" ||
		cfg.RedirectURI() != "https://example.com/cb" ||
		cfg.BackendURL() != "https://api.example.com" {
		t.Errorf("stored settings not FEFF-normalized: user=%q root=%q primary=%q client=%q redirect=%q backend=%q",
			cfg.AdminUsername(), cfg.RootFolderID(), cfg.PrimaryDownloadAccount(),
			cfg.ClientID(), cfg.RedirectURI(), cfg.BackendURL())
	}

	for name, override := range map[string][2]string{
		"root":    {"root_folder_id", "ro\uFEFFot"},
		"primary": {"primary_download_account", "us\uFEFFer@example.com"},
		"client":  {"client_id", "a\uFEFFb.apps.googleusercontent.com"},
		"backend": {"backend_url", "https://api\uFEFF.example.com"},
	} {
		fields := map[string]string{
			"root_folder_id":           "root-id",
			"primary_download_account": "user@example.com",
			"account_storage_cap_gib":  "13",
			"admin_username":           "boss",
			"client_id":                "x.apps.googleusercontent.com",
			"redirect_uri":             "https://example.com/cb",
			"backend_url":              "https://api.example.com",
			"settings_version":         cfg.SettingsVersion(),
		}
		fields[override[0]] = override[1]
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if rec := post(string(raw)); rec.Code != http.StatusBadRequest {
			t.Errorf("internal FEFF %s: got %d (%s), want 400", name, rec.Code, rec.Body.String())
		}
	}
}

// round27TokenBackup builds a valid backup carrying one token
// record with the given client_id (secrets sealed under the
// backup's token key, as a real export carries them).
func round27TokenBackup(t *testing.T, clientID string) string {
	t.Helper()
	aead, err := crypto.NewSecretAEAD("eb0106552b748dd873241cf72f319034e6bece6117616f27dc74a200bdf7fe9b")
	if err != nil {
		t.Fatal(err)
	}
	encRefresh, err := crypto.EncryptSecret(aead, "refresh-token-value")
	if err != nil {
		t.Fatal(err)
	}
	encSecret, err := crypto.EncryptSecret(aead, " padded-client-secret ")
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := json.Marshal(map[string]interface{}{
		"a@example.com": map[string]interface{}{
			"refresh_token": encRefresh,
			"client_id":     clientID,
			"client_secret": encSecret,
			"scopes":        []string{"https://www.googleapis.com/auth/drive"},
			"future_field":  "keep-me",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return validBackupJSON(t, nil, string(tokens))
}

// Round 27 #2: a token record's padded client_id passed backup
// validation (suffix only), was installed and sent to Google
// verbatim, and a whitespace-only value blocked the config
// fallback. Validation now trims/FEFF-strips and installs the
// normalized value; whitespace-only clears. The record's
// client_secret (a secret) and unknown fields are untouched.
func TestBackupTokenRecordClientIDNormalized(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"leading space":   {" rec.apps.googleusercontent.com", "rec.apps.googleusercontent.com"},
		"padded":          {"  rec.apps.googleusercontent.com\t", "rec.apps.googleusercontent.com"},
		"feff padded":     {"\uFEFFrec.apps.googleusercontent.com\uFEFF", "rec.apps.googleusercontent.com"},
		"whitespace only": {"   ", ""},
		"feff only":       {"\uFEFF", ""},
		"canonical":       {"rec.apps.googleusercontent.com", "rec.apps.googleusercontent.com"},
	} {
		t.Run(name, func(t *testing.T) {
			body := round27TokenBackup(t, tc.in)
			var backup backupFile
			if err := json.Unmarshal([]byte(body), &backup); err != nil {
				t.Fatal(err)
			}
			if _, err := validateBackup(&backup); err != nil {
				t.Fatalf("validateBackup: %v", err)
			}
			var rec drive.TokenRecord
			if err := json.Unmarshal(backup.Tokens["a@example.com"], &rec); err != nil {
				t.Fatal(err)
			}
			if rec.ClientID != tc.want {
				t.Errorf("installed record client_id = %q, want %q", rec.ClientID, tc.want)
			}
			if string(rec.Extra["future_field"]) != `"keep-me"` {
				t.Errorf("unknown record field lost: %v", rec.Extra)
			}
			// The sealed client_secret rides through byte-identical.
			var before backupFile
			if err := json.Unmarshal([]byte(body), &before); err != nil {
				t.Fatal(err)
			}
			var recBefore drive.TokenRecord
			if err := json.Unmarshal(before.Tokens["a@example.com"], &recBefore); err != nil {
				t.Fatal(err)
			}
			if rec.ClientSecret != recBefore.ClientSecret {
				t.Error("record client_secret was rewritten")
			}
			aead, err := crypto.NewSecretAEAD("eb0106552b748dd873241cf72f319034e6bece6117616f27dc74a200bdf7fe9b")
			if err != nil {
				t.Fatal(err)
			}
			plain, err := crypto.DecryptSecret(aead, rec.ClientSecret)
			if err != nil || plain != " padded-client-secret " {
				t.Errorf("record client_secret plaintext = %q (%v), want verbatim padded secret", plain, err)
			}
		})
	}
	for name, in := range map[string]string{
		"padded garbage": " garbage ",
		"internal feff":  "a\uFEFFb.apps.googleusercontent.com",
		"internal space": "a b.apps.googleusercontent.com",
		"non-google":     "rec.example.com",
	} {
		t.Run(name, func(t *testing.T) {
			var backup backupFile
			if err := json.Unmarshal([]byte(round27TokenBackup(t, in)), &backup); err != nil {
				t.Fatal(err)
			}
			if _, err := validateBackup(&backup); err == nil {
				t.Fatalf("validateBackup(client_id=%q) = nil, want rejection", in)
			}
		})
	}

	// Full import installs the normalized record on disk.
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup",
		round27TokenBackup(t, " \uFEFFrec.apps.googleusercontent.com ")))
	if rec.Code != http.StatusOK {
		t.Fatalf("import: got %d (%s)", rec.Code, rec.Body.String())
	}
	data, err := os.ReadFile(filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"client_id": "rec.apps.googleusercontent.com"`) &&
		!strings.Contains(string(data), `"client_id":"rec.apps.googleusercontent.com"`) {
		t.Errorf("token store lacks normalized client_id: %s", data)
	}
	if strings.Contains(string(data), "\uFEFF") {
		t.Errorf("token store still carries FEFF: %s", data)
	}
}

// Round 27 #3: backup service accounts validated client_email
// trimmed/lowercased but installed the JSON verbatim, so a
// padded/uppercase email became the JWT issuer while the panel
// showed the normalized address. Non-canonical client_email
// is now refused with the canonical spelling to fix it to;
// export of a hand-edited stored file refuses the same way.
func TestBackupServiceAccountNonCanonicalEmailRejected(t *testing.T) {
	sa := func(email string) json.RawMessage {
		raw, _ := json.Marshal(map[string]string{
			"type":         "service_account",
			"private_key":  testSAPrivateKeyPEM,
			"token_uri":    "https://oauth2.googleapis.com/token",
			"client_email": email,
		})
		return raw
	}
	if err := validateServiceAccounts(map[string]json.RawMessage{"sa.json": sa("sa@example.com")}); err != nil {
		t.Fatalf("canonical SA rejected: %v", err)
	}
	for name, email := range map[string]string{
		"padded":    " sa@example.com ",
		"feff":      "\uFEFFsa@example.com\uFEFF",
		"uppercase": "SA@Example.com",
		"mixed":     " SA@example.com",
	} {
		err := validateServiceAccounts(map[string]json.RawMessage{"sa.json": sa(email)})
		if err == nil || !strings.Contains(err.Error(), "non-canonical client_email") ||
			!strings.Contains(err.Error(), `"sa@example.com"`) {
			t.Errorf("%s: err = %v, want non-canonical refusal naming the fix", name, err)
		}
	}

	// Export refuses a stored hand-edited SA file instead of
	// handing out a backup that installs a dead account.
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.CredentialsDir(), "sa.json"),
		sa(" SA@Example.com "), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "non-canonical client_email") {
		t.Fatalf("export with padded SA email: got %d (%s), want 409 naming the defect", rec.Code, rec.Body.String())
	}
}

// Round 27 #3 (pool side): a hand-edited on-disk SA file with
// a padded/uppercase client_email pools under the normalized
// address with the credential JSON canonicalized for Google
// (see drive canonicalServiceAccountJSON), not as a
// clean-looking dead account.
func TestPoolLoadsPaddedServiceAccountNormalized(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	sa := round10ServiceAccountJSON(t, " \uFEFFSA@Example.com ")
	if err := os.WriteFile(filepath.Join(cfg.CredentialsDir(), "sa.json"), []byte(sa), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pool.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	emails := pool.Emails()
	if len(emails) != 1 || emails[0] != "sa@example.com" {
		t.Fatalf("pooled emails = %v, want [sa@example.com]", emails)
	}
}

// Round 27 #4 (backup): FEFF-padded config identifiers install
// normalized (like whitespace padding since round 26);
// internal FEFF is rejected where a charset applies.
func TestBackupFEFFIdentifiersNormalized(t *testing.T) {
	var backup backupFile
	body := validBackupJSON(t, map[string]interface{}{
		"admin_username":           "\uFEFFboss\uFEFF",
		"root_folder_id":           "\uFEFFroot-folder-id\uFEFF",
		"client_id":                "\uFEFF123-abc.apps.googleusercontent.com\uFEFF",
		"primary_download_account": "\uFEFFUser@Example.com\uFEFF",
		"backend_url":              "\uFEFFhttps://api.example.com\uFEFF",
		"redirect_uri":             "\uFEFFhttps://example.com/cb\uFEFF",
	}, `{}`)
	if err := json.Unmarshal([]byte(body), &backup); err != nil {
		t.Fatal(err)
	}
	if _, err := validateBackup(&backup); err != nil {
		t.Fatalf("validateBackup with FEFF-padded identifiers: %v", err)
	}
	for key, want := range map[string]string{
		"admin_username":           "boss",
		"root_folder_id":           "root-folder-id",
		"client_id":                "123-abc.apps.googleusercontent.com",
		"primary_download_account": "user@example.com",
		"backend_url":              "https://api.example.com",
		"redirect_uri":             "https://example.com/cb",
	} {
		if got, _ := backupConfigString(backup.Config, key); got != want {
			t.Errorf("validated %s = %q, want %q", key, got, want)
		}
	}

	for name, overrides := range map[string]map[string]interface{}{
		"internal feff username": {"admin_username": "bo\uFEFFss"},
		"internal feff root":     {"root_folder_id": "ro\uFEFFot"},
		"internal feff client":   {"client_id": "a\uFEFFb.apps.googleusercontent.com"},
		"internal feff primary":  {"primary_download_account": "us\uFEFFer@example.com"},
		"internal feff backend":  {"backend_url": "https://api\uFEFF.example.com"},
		"feff only username":     {"admin_username": "\uFEFF"},
	} {
		t.Run(name, func(t *testing.T) {
			var b backupFile
			if err := json.Unmarshal([]byte(validBackupJSON(t, overrides, `{}`)), &b); err != nil {
				t.Fatal(err)
			}
			if _, err := validateBackup(&b); err == nil {
				t.Fatalf("validateBackup(%v) = nil, want rejection", overrides)
			}
		})
	}
}
