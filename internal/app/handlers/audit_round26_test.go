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

// Round 26 (Low): root_folder_id and client_id were not
// whitespace-trimmed on backup import, unlike the write paths and
// primary_download_account. A backup carrying " <root-id> "
// imported and re-exported cleanly yet never matched a Drive
// folder; a padded client_id was refused at export while the
// loader kept it and OAuth sent it to Google verbatim.
// validateBackup now normalizes every non-secret identifier/URL
// field exactly like config load (trim; canonical URLs) and
// installs the normalized value, so import and export agree.
// Secrets are never trimmed.
func TestBackupPaddedIdentifiersNormalizedOnValidateAndInstall(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	body := validBackupJSON(t, map[string]interface{}{
		"root_folder_id": "  root-folder-id\t",
		"client_id":      " 123-abc.apps.googleusercontent.com ",
		"admin_username": " boss ",
		"redirect_uri":   " https://Example.com:443/cb ",
		"backend_url":    " HTTPS://API.Example.COM:443/ ",
		"auth_url":       " https://auth.example.com ",
		"secret_key":     " 48eda9d02f517a33dca485c2809bd6bf6d2b72dc612a3e6d68ad9f0c6a092291 ",
	}, `{}`)

	// Validation normalizes the in-memory backup config.
	var backup backupFile
	if err := json.Unmarshal([]byte(body), &backup); err != nil {
		t.Fatal(err)
	}
	if _, err := validateBackup(&backup); err != nil {
		t.Fatalf("validateBackup with padded identifiers: %v", err)
	}
	for key, want := range map[string]string{
		"root_folder_id": "root-folder-id",
		"client_id":      "123-abc.apps.googleusercontent.com",
		"admin_username": "boss",
		"redirect_uri":   "https://example.com/cb",
		"backend_url":    "https://api.example.com",
		"auth_url":       "https://auth.example.com",
		// Secrets keep their whitespace: it is part of the value.
		"secret_key": " 48eda9d02f517a33dca485c2809bd6bf6d2b72dc612a3e6d68ad9f0c6a092291 ",
	} {
		if got, _ := backupConfigString(backup.Config, key); got != want {
			t.Errorf("validated %s = %q, want %q", key, got, want)
		}
	}

	// Whitespace-only values clear (root then placeholders at
	// load), matching a hand-edited config.
	for _, key := range []string{"root_folder_id", "client_id", "redirect_uri", "backend_url", "auth_url"} {
		backup.Config[key] = json.RawMessage(`"   "`)
	}
	if _, err := validateBackup(&backup); err != nil {
		t.Fatalf("validateBackup with whitespace-only identifiers: %v", err)
	}
	for _, key := range []string{"root_folder_id", "client_id", "redirect_uri", "backend_url", "auth_url"} {
		if got, _ := backupConfigString(backup.Config, key); got != "" {
			t.Errorf("whitespace-only %s = %q, want cleared", key, got)
		}
	}

	// Full import installs the normalized values, working.
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("import: got %d (%s)", rec.Code, rec.Body.String())
	}
	if got := cfg.RootFolderID(); got != "root-folder-id" {
		t.Errorf("installed root = %q, want root-folder-id", got)
	}
	if got := cfg.ClientID(); got != "123-abc.apps.googleusercontent.com" {
		t.Errorf("installed client_id = %q, want trimmed", got)
	}
	if got := cfg.AdminUsername(); got != "boss" {
		t.Errorf("installed admin_username = %q, want boss", got)
	}
	if got := cfg.BackendURL(); got != "https://api.example.com" {
		t.Errorf("installed backend_url = %q, want canonical", got)
	}
	data, err := os.ReadFile(cfg.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"root_folder_id": "root-folder-id"`) {
		t.Errorf("config on disk lacks normalized root: %s", data)
	}
}

// Round 26: trimming must not rescue values that are invalid after
// the trim — internal-space usernames and non-Google client IDs
// are still refused.
func TestBackupInvalidAfterTrimStillRejected(t *testing.T) {
	for name, overrides := range map[string]map[string]interface{}{
		"internal space username": {"admin_username": " bo ss "},
		"whitespace username":     {"admin_username": "   "},
		"non-google client_id":    {"client_id": " 123-abc.example.com "},
		"bad redirect_uri":        {"redirect_uri": " notaurl "},
		"bad backend_url":         {"backend_url": " ftp://example.com "},
	} {
		t.Run(name, func(t *testing.T) {
			var backup backupFile
			body := validBackupJSON(t, overrides, `{}`)
			if err := json.Unmarshal([]byte(body), &backup); err != nil {
				t.Fatal(err)
			}
			if _, err := validateBackup(&backup); err == nil {
				t.Fatalf("validateBackup(%v) = nil, want rejection", overrides)
			}
		})
	}
}

// Round 26: export of a stored config whose identifiers are padded
// on disk (hand-edited; the loader trims in memory but the raw
// file is what export reads) now succeeds and hands out the
// trimmed/canonical values the running server actually uses,
// instead of refusing over the padded client_id or exporting an
// unmatchable padded root.
func TestBackupExportPaddedStoredConfigNormalized(t *testing.T) {
	resetAuthLimitersForTest()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	hash, err := crypto.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oauth_config.json")
	content := fmt.Sprintf(`{"secret_key":"353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a","token_encryption_key":"368301c2b7276bc34a983b3db7737af6cf03bb8826bd6365ef02143560e51f91","root_folder_id":" root-folder-id ","client_id":" 123-abc.apps.googleusercontent.com ","admin_username":" boss ","backend_url":" HTTPS://API.Example.COM:443/ ","admin_password_hash":%q}`, hash)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("export: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var backup backupFile
	if err := json.Unmarshal(rec.Body.Bytes(), &backup); err != nil {
		t.Fatalf("export body: %v", err)
	}
	for key, want := range map[string]string{
		"root_folder_id": "root-folder-id",
		"client_id":      "123-abc.apps.googleusercontent.com",
		"admin_username": "boss",
		"backend_url":    "https://api.example.com",
	} {
		if got, _ := backupConfigString(backup.Config, key); got != want {
			t.Errorf("exported %s = %q, want %q", key, got, want)
		}
	}
	// And the exported file imports cleanly.
	exported := rec.Body.String()
	pool := drive.NewPool(cfg)
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", exported))
	if rec.Code != http.StatusOK {
		t.Fatalf("re-import of export: got %d (%s)", rec.Code, rec.Body.String())
	}
	if got := cfg.RootFolderID(); got != "root-folder-id" {
		t.Errorf("root after re-import = %q, want root-folder-id", got)
	}
}
