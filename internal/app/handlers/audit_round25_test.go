package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
)

// Round 25 (Low) #1: the nested "revoked_jtis" denylist map was
// not raw-key checked. The config scan skipped config values
// whole, so {"revoked_jtis":{"<jti>":<future>,"<jti>":0}}
// imported (and exported) cleanly while validation and the
// config loader map-decoded it last-wins — the expired entry
// won and the revocation silently stopped applying — and an
// unpaired-surrogate jti key was renamed to U+FFFD and never
// matched a session. The checker now descends one level into
// "revoked_jtis" with the same duplicate/rename machinery; jti
// keys are case-sensitive, so there is no fold check there.
func TestCheckBackupRawKeysRevokedJTIs(t *testing.T) {
	refuse := map[string]struct {
		body string
		want []string
	}{
		"duplicate jti future then expired": {
			`{"version":1,"config":{"revoked_jtis":{"jti-1":9999999999,"jti-1":0}},"tokens":{}}`,
			[]string{`"revoked_jtis" object`, `"jti-1"`, "duplicated", "backup file", "import again"},
		},
		"duplicate jti escaped spelling": {
			`{"version":1,"config":{"revoked_jtis":{"jti-1":9999999999,"jti\u002d1":0}},"tokens":{}}`,
			[]string{`"revoked_jtis" object`, `"jti-1"`, "duplicated"},
		},
		"surrogate jti": {
			`{"version":1,"config":{"revoked_jtis":{"jti` + `\ud800` + `":9999999999}},"tokens":{}}`,
			[]string{`"revoked_jtis" object`, `\ud800`, "unpaired surrogate", "rename", "import again"},
		},
		"invalid utf8 jti": {
			"{\"version\":1,\"config\":{\"revoked_jtis\":{\"jti\xff\":9999999999}},\"tokens\":{}}",
			[]string{`"revoked_jtis" object`, "not valid UTF-8", "rename", "import again"},
		},
		"jti collapse surrogate vs literal fffd": {
			"{\"version\":1,\"config\":{\"revoked_jtis\":{\"jti\\ud800\":9999999999,\"jti\ufffd\":0}},\"tokens\":{}}",
			[]string{`"revoked_jtis" object`, "duplicated"},
		},
	}
	for name, tc := range refuse {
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

	ok := map[string]string{
		"normal denylist":      `{"version":1,"config":{"revoked_jtis":{"jti-1":9999999999,"jti-2":9999999999}},"tokens":{}}`,
		"case-differing jtis":  `{"version":1,"config":{"revoked_jtis":{"AbC":9999999999,"aBc":9999999999,"ABC":9999999999}},"tokens":{}}`,
		"empty denylist":       `{"version":1,"config":{"revoked_jtis":{}},"tokens":{}}`,
		"paired surrogate jti": `{"version":1,"config":{"revoked_jtis":{"` + `\ud83d\ude00` + `":9999999999}},"tokens":{}}`,
		"literal fffd jti":     "{\"version\":1,\"config\":{\"revoked_jtis\":{\"\ufffd\":9999999999}},\"tokens\":{}}",
		// Shape errors stay Decode/validation's to report.
		"null denylist":   `{"version":1,"config":{"revoked_jtis":null},"tokens":{}}`,
		"array denylist":  `{"version":1,"config":{"revoked_jtis":[]},"tokens":{}}`,
		"number denylist": `{"version":1,"config":{"revoked_jtis":42},"tokens":{}}`,
		// Unknown nested config values without duplicates still
		// travel verbatim. (A duplicate inside one is now
		// refused: the scan is recursive for all config values,
		// since unknown keys round-trip through the config
		// persist map decode — see TestBackupRecursiveDuplicateKeys.)
		"unknown nested config object": `{"version":1,"config":{"future_setting":{"a":1,"b":2}},"tokens":{}}`,
	}
	for name, body := range ok {
		t.Run(name, func(t *testing.T) {
			if err := checkBackupRawKeys([]byte(body)); err != nil {
				t.Fatalf("checkBackupRawKeys(%q) = %v, want nil (Decode/validator decides)", body, err)
			}
		})
	}
}

func TestImportBackupRefusesRevokedJTIDefects(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)

	withDenylist := func(denylist string) string {
		return strings.Replace(validBackupJSON(t, nil, ""), `"config":{`,
			`"config":{"revoked_jtis":`+denylist+`,`, 1)
	}
	cases := map[string]struct {
		body string
		want string
	}{
		// Before the descent this imported with the revocation
		// already expired by the duplicate's 0.
		"duplicate jti": {
			withDenylist(`{"jti-1":9999999999,"jti-1":0}`),
			"duplicated",
		},
		"surrogate jti": {
			withDenylist(`{"jti` + `\ud800` + `":9999999999}`),
			"unpaired surrogate",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", tc.body))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("import: got %d (%s), want 400", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), `revoked_jtis`) ||
				!strings.Contains(rec.Body.String(), tc.want) ||
				!strings.Contains(rec.Body.String(), "import again") {
				t.Fatalf("import refusal is not clear/actionable: %s", rec.Body.String())
			}
		})
	}
	if cfg.SecretKey() != "353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a" {
		t.Fatalf("live secret changed by refused imports: %q", cfg.SecretKey())
	}

	// A normal denylist — including case-differing jtis, which
	// are distinct revocations — still imports intact.
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup",
		withDenylist(`{"AbC":9999999999,"aBc":9999999999}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("normal revoked_jtis import: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	configData, err := os.ReadFile(cfg.ConfigPath())
	if err != nil || !strings.Contains(string(configData), `"AbC"`) ||
		!strings.Contains(string(configData), `"aBc"`) {
		t.Fatalf("case-differing jtis not preserved: %v %s", err, configData)
	}
}

// The export round-trip inherits the revoked_jtis check through
// the same checker, with export wording (round 25 #3): the
// stored oauth_config.json is named, not a backup file.
func TestValidateExportRoundTripRefusesRevokedJTIDefects(t *testing.T) {
	for name, denylist := range map[string]string{
		"duplicate jti": `{"jti-1":9999999999,"jti-1":0}`,
		"surrogate jti": `{"jti\ud800":9999999999}`,
	} {
		t.Run(name, func(t *testing.T) {
			var backup backupFile
			if err := json.Unmarshal([]byte(validBackupJSON(t, nil, "")), &backup); err != nil {
				t.Fatal(err)
			}
			backup.Config["revoked_jtis"] = json.RawMessage(denylist)
			data, err := json.Marshal(backup)
			if err != nil {
				t.Fatal(err)
			}
			err = validateExportRoundTrip(&backup, data)
			if err == nil {
				t.Fatalf("validateExportRoundTrip(%s) = nil, want refusal", denylist)
			}
			for _, want := range []string{`"revoked_jtis" object`, "oauth_config.json", "export again"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("export refusal %q does not contain %q", err.Error(), want)
				}
			}
			if strings.Contains(err.Error(), "backup file") ||
				strings.Contains(err.Error(), "import again") {
				t.Fatalf("export refusal points at a nonexistent backup file: %q", err.Error())
			}
		})
	}

	// A normal denylist round-trips fine.
	var backup backupFile
	if err := json.Unmarshal([]byte(validBackupJSON(t,
		map[string]interface{}{"revoked_jtis": map[string]int64{"AbC": 9999999999, "aBc": 9999999999}},
		"")), &backup); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(backup)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateExportRoundTrip(&backup, data); err != nil {
		t.Fatalf("validateExportRoundTrip(normal revoked_jtis) = %v, want nil", err)
	}
}

// Round 25 (Low) #3: the raw-key checker's refusal messages told
// the operator to rename/remove the key "in the backup file and
// import again" even on export, where no backup file exists yet
// and the defect lives in a stored file. The checker wording is
// now parameterized by direction: export names the stored file
// to fix (oauth_tokens.json / oauth_config.json / the
// service-account file) and says to export again; import keeps
// the backup-file wording. No secret values in either.
func TestRawKeyRefusalWordingByDirection(t *testing.T) {
	cases := map[string]struct {
		body       string
		storedFile string
	}{
		"token Refresh_Token shadow": {
			`{"version":1,"config":{},"tokens":{"a@example.com":{"Refresh_Token":"plain-refresh","refresh_token":"enc:v1:x","scopes":[]}}}`,
			"oauth_tokens.json",
		},
		"token refresh_token duplicate": {
			`{"version":1,"config":{},"tokens":{"a@example.com":{"refresh_token":"plain-refresh","refresh_token":"enc:v1:x","scopes":[]}}}`,
			"oauth_tokens.json",
		},
		"config Client_Secret shadow": {
			`{"version":1,"config":{"Client_Secret":"plain-secret","client_secret":"enc:v1:x"},"tokens":{}}`,
			"oauth_config.json",
		},
		"config client_secret duplicate": {
			`{"version":1,"config":{"client_secret":"plain-secret","client_secret":"enc:v1:x"},"tokens":{}}`,
			"oauth_config.json",
		},
		"sa Private_Key shadow": {
			`{"version":1,"config":{},"tokens":{},"service_accounts":{"sa.json":{"type":"service_account","Private_Key":"plain-key","private_key":"-----BEGIN PRIVATE KEY-----","client_email":"sa@example.com"}}}`,
			`the service account file "sa.json"`,
		},
		"sa private_key duplicate": {
			`{"version":1,"config":{},"tokens":{},"service_accounts":{"sa.json":{"type":"service_account","private_key":"plain-key","private_key":"-----BEGIN PRIVATE KEY-----","client_email":"sa@example.com"}}}`,
			`the service account file "sa.json"`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			// Import direction: backup-file wording, unchanged.
			err := checkBackupRawKeys([]byte(tc.body))
			if err == nil {
				t.Fatal("checkBackupRawKeys = nil, want refusal")
			}
			if !strings.Contains(err.Error(), "in the backup file") ||
				!strings.Contains(err.Error(), "import again") ||
				strings.Contains(err.Error(), tc.storedFile) {
				t.Fatalf("import refusal wording wrong: %q", err.Error())
			}

			// Export direction: the checker validateExportRoundTrip
			// runs on the marshaled bytes (handler-level wiring is
			// covered below; a duplicate config key itself collapses
			// in the config map before marshaling and is refused
			// earlier, reading the stored file).
			err = checkExportBackupRawKeys([]byte(tc.body))
			if err == nil {
				t.Fatal("checkExportBackupRawKeys = nil, want refusal")
			}
			if !strings.Contains(err.Error(), "in "+tc.storedFile) ||
				!strings.Contains(err.Error(), "export again") {
				t.Fatalf("export refusal does not name the stored file: %q", err.Error())
			}
			if strings.Contains(err.Error(), "backup file") ||
				strings.Contains(err.Error(), "import again") {
				t.Fatalf("export refusal points at a nonexistent backup file: %q", err.Error())
			}
			for _, secret := range []string{"plain-refresh", "plain-secret", "plain-key"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("export refusal leaks a secret value: %q", err.Error())
				}
			}
		})
	}
}

// Handler level: a stored shadow refuses export with the same
// status/code as before, but the detail now names the stored
// file to fix instead of a backup file.
func TestExportBackupStoredShadowNamesStoredFile(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	aead, err := crypto.NewSecretAEAD(cfg.TokenKey())
	if err != nil {
		t.Fatal(err)
	}
	encRefresh, err := crypto.EncryptSecret(aead, "refresh-token-value")
	if err != nil {
		t.Fatal(err)
	}
	tokens := `{"a@example.com":{"Refresh_Token":"plain-refresh","refresh_token":"` + encRefresh +
		`","scopes":["https://www.googleapis.com/auth/drive"]}}`
	if err := os.WriteFile(filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json"),
		[]byte(tokens), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict {
		t.Fatalf("export: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"backup_not_restorable", "Refresh_Token", "oauth_tokens.json", "export again"} {
		if !strings.Contains(body, want) {
			t.Fatalf("export refusal %q does not contain %q", body, want)
		}
	}
	if strings.Contains(body, "in the backup file") ||
		strings.Contains(body, "import again") ||
		strings.Contains(body, "plain-refresh") {
		t.Fatalf("export refusal has wrong guidance or leaks a secret: %s", body)
	}
}

// Handler level, finding #1 on export: a stored config whose
// revoked_jtis carries a duplicate jti (loaded last-wins, so the
// server runs with the revocation already dropped) must not be
// handed out as a clean backup; the refusal names
// oauth_config.json.
func TestExportBackupStoredDuplicateJTIRefused(t *testing.T) {
	resetAuthLimitersForTest()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	hash, err := crypto.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oauth_config.json")
	content := fmt.Sprintf(`{"secret_key":"353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a","token_encryption_key":"368301c2b7276bc34a983b3db7737af6cf03bb8826bd6365ef02143560e51f91","root_folder_id":"abc","admin_username":"admin","admin_password_hash":%q,"revoked_jtis":{"jti-1":9999999999,"jti-1":0}}`, hash)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict {
		t.Fatalf("export: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"backup_not_restorable", "revoked_jtis", "duplicated", "oauth_config.json", "export again"} {
		if !strings.Contains(body, want) {
			t.Fatalf("export refusal %q does not contain %q", body, want)
		}
	}
	if strings.Contains(body, "in the backup file") ||
		strings.Contains(body, "import again") {
		t.Fatalf("export refusal points at a nonexistent backup file: %s", body)
	}
}

// Round 25 (Low) #2: ListFiles' no-account branch always
// answered is_root:true, so when the pool emptied while a
// subfolder was displayed (or a reload landed on a subfolder
// with no accounts), the frontend rendered the no-account
// message titled as that subfolder but with no parent-directory
// row (it renders the row only when !is_root). IsRoot now
// follows the requested folder, as on the success path; the
// unconfigured-placeholder branch stays is_root:true.
func TestListFilesNoAccountIsRootFollowsFolder(t *testing.T) {
	cfg := testConfig(t) // root_folder_id = "abc", empty pool
	pool := drive.NewPool(cfg)

	cases := map[string]struct {
		target      string
		wantFolder  string
		wantIsRoot  bool
		wantMessage string
	}{
		"default root": {
			"/api/files", "abc", true, "No Google Drive account is connected yet",
		},
		"explicit root": {
			"/api/files?folder_id=abc", "abc", true, "No Google Drive account is connected yet",
		},
		"subfolder": {
			"/api/files?folder_id=subfolder123", "subfolder123", false, "No Google Drive account is connected yet",
		},
		"placeholder": {
			"/api/files?folder_id=" + rootPlaceholder, rootPlaceholder, true, "archive root is not configured yet",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			ListFiles(cfg, pool).ServeHTTP(rec, httptest.NewRequest("GET", tc.target, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("got %d (%s), want 200", rec.Code, rec.Body.String())
			}
			var resp rootUnconfiguredResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode %q: %v", rec.Body.String(), err)
			}
			if resp.CurrentFolder != tc.wantFolder || resp.IsRoot != tc.wantIsRoot {
				t.Fatalf("got current_folder=%q is_root=%v, want %q/%v",
					resp.CurrentFolder, resp.IsRoot, tc.wantFolder, tc.wantIsRoot)
			}
			if !strings.Contains(resp.Message, tc.wantMessage) {
				t.Fatalf("message %q does not contain %q", resp.Message, tc.wantMessage)
			}
			if len(resp.Files) != 0 {
				t.Fatalf("files = %v, want empty", resp.Files)
			}
		})
	}
}
