package handlers

import (
	"context"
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

// Round 4 #4: export refuses a backup larger than the import limit
// (same maxBackupBytes constant), instead of handing out a file
// import would reject as too large.
func TestBackupExportRejectsOversize(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	hash, err := crypto.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oauth_config.json")
	// An oversized preserved unknown value pushes the marshaled
	// backup past the import limit.
	content := fmt.Sprintf(`{"secret_key":"353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a","token_encryption_key":"368301c2b7276bc34a983b3db7737af6cf03bb8826bd6365ef02143560e51f91","root_folder_id":"abc","admin_username":"admin","admin_password_hash":%q,"oversized_note":%q}`,
		hash, strings.Repeat("x", maxBackupBytes))
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "backup_too_large") {
		t.Fatalf("oversize export: got %d (%s), want 409 backup_too_large",
			rec.Code, rec.Body.String()[:min(200, rec.Body.Len())])
	}
	if rec.Body.Len() > 4096 {
		t.Fatalf("oversize export body = %d bytes, want a small error", rec.Body.Len())
	}
}

// Round 4 #9 (backup side): primary_download_account is trimmed +
// lowercased in backup validation and installed normalized, so
// " User@Example.com " restores to a pool-matching account.
func TestBackupPrimaryNormalizedOnValidateAndInstall(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	body := validBackupJSON(t, map[string]interface{}{
		"primary_download_account": "  User@Example.COM ",
	}, `{}`)
	// Validation normalizes the in-memory backup config.
	var backup backupFile
	if err := json.Unmarshal([]byte(body), &backup); err != nil {
		t.Fatal(err)
	}
	if _, err := validateBackup(&backup); err != nil {
		t.Fatalf("validateBackup with padded primary: %v", err)
	}
	if got, _ := backupConfigString(backup.Config, "primary_download_account"); got != "user@example.com" {
		t.Fatalf("validated primary = %q, want user@example.com", got)
	}
	// Whitespace-only clears instead of failing.
	backup.Config["primary_download_account"] = json.RawMessage(`"   "`)
	if _, err := validateBackup(&backup); err != nil {
		t.Fatalf("validateBackup with whitespace primary: %v", err)
	}
	if got, _ := backupConfigString(backup.Config, "primary_download_account"); got != "" {
		t.Fatalf("whitespace primary = %q, want cleared", got)
	}
	// Full import installs the normalized value.
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("import: got %d (%s)", rec.Code, rec.Body.String())
	}
	if got := cfg.PrimaryDownloadAccount(); got != "user@example.com" {
		t.Fatalf("installed primary = %q, want user@example.com", got)
	}
	data, err := os.ReadFile(cfg.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"primary_download_account": "user@example.com"`) {
		t.Fatalf("config on disk lacks normalized primary: %s", data)
	}
}

// Round 4 #8: OAuth validate probe succeeds only on a 2xx
// carrying an access_token (round 14: an empty/unparseable 2xx
// proves nothing) or the known invalid_grant at 400; non-2xx
// with no/unknown error fails.
func TestOAuthProbeClassification(t *testing.T) {
	cases := []struct {
		status int
		err    string
		token  bool
		want   bool
	}{
		{200, "", true, true},
		{200, "", false, false},
		{204, "", false, false},
		{400, "invalid_grant", false, true},
		// Round 13: the verdict respects HTTP status — an
		// invalid_grant body on 2xx/3xx/5xx is not Google
		// authenticating the client.
		{200, "invalid_grant", false, false},
		{302, "invalid_grant", false, false},
		{500, "invalid_grant", false, false},
		{503, "redirect_uri_mismatch", false, false},
		{500, "", false, false},
		{502, "", false, false},
		{404, "", false, false},
		{301, "", false, false},
		{500, "some_unknown_error", false, false},
		{400, "invalid_client", false, false},
		{400, "redirect_uri_mismatch", false, false},
		{200, "invalid_client", false, false},
	}
	for _, c := range cases {
		if ok, _ := classifyProbeResult(c.status, c.err, "desc", c.token); ok != c.want {
			t.Errorf("classifyProbeResult(%d, %q) = %v, want %v", c.status, c.err, ok, c.want)
		}
	}
	// End-to-end through probeGoogleCredentials against a local
	// endpoint answering 500 with a non-JSON body (previously
	// reported as accepted credentials).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("<html>proxy error</html>"))
	}))
	defer srv.Close()
	old := googleTokenURL
	googleTokenURL = srv.URL
	defer func() { googleTokenURL = old }()
	if ok, msg := probeGoogleCredentials(context.Background(), "id.apps.googleusercontent.com", "secret", "https://example.com/cb"); ok {
		t.Fatalf("500 probe reported success: %s", msg)
	}
}
