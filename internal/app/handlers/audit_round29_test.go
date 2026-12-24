package handlers

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"drivestash/internal/app/drive"
)

// Round 29 (Low) #2: email validity was not single-sourced.
// drive.ValidAccountEmail caps a normalized address at 320
// chars (pool load, DeleteAccount, backup token keys), but
// the handlers' emailRe had no cap, so a 321+ char service
// account client_email imported/exported fine and then pooled
// as a dead account the panel could not delete (400), and an
// overlong primary_download_account saved in settings/backup
// could never match a pooled account. Every site now uses
// drive.ValidAccountEmail; exactly 320 stays accepted.

var (
	round29Email320 = strings.Repeat("a", 308) + "@example.com"
	round29Email321 = strings.Repeat("a", 309) + "@example.com"
)

func round29ServiceAccount(email string) json.RawMessage {
	raw, _ := json.Marshal(map[string]string{
		"type":         "service_account",
		"private_key":  testSAPrivateKeyPEM,
		"token_uri":    "https://oauth2.googleapis.com/token",
		"client_email": email,
	})
	return raw
}

func TestBackupServiceAccountOverlongEmailRejected(t *testing.T) {
	if len(round29Email320) != 320 || len(round29Email321) != 321 {
		t.Fatalf("fixture lengths %d/%d, want 320/321",
			len(round29Email320), len(round29Email321))
	}
	if err := validateServiceAccounts(map[string]json.RawMessage{
		"sa.json": round29ServiceAccount(round29Email320),
	}); err != nil {
		t.Errorf("320-char client_email rejected: %v", err)
	}
	if err := validateServiceAccounts(map[string]json.RawMessage{
		"sa.json": round29ServiceAccount(round29Email321),
	}); err == nil || !strings.Contains(err.Error(), "invalid client_email") {
		t.Errorf("321-char client_email: err = %v, want invalid client_email refusal", err)
	}

	// Import refuses the overlong account instead of
	// installing a dead one; exactly 320 imports.
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	importWithSA := func(email string) *httptest.ResponseRecorder {
		body := strings.TrimSuffix(validBackupJSON(t, nil, ""), "}") +
			`,"service_accounts":{"sa.json":` +
			string(round29ServiceAccount(email)) + `}}`
		rec := httptest.NewRecorder()
		ImportBackup(cfg, pool).ServeHTTP(rec,
			stepUpReq("POST", "/api/admin/backup", body))
		return rec
	}
	if rec := importWithSA(round29Email321); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "invalid client_email") {
		t.Errorf("import 321-char SA: got %d (%s), want 400 invalid client_email",
			rec.Code, rec.Body.String())
	}
	if rec := importWithSA(round29Email320); rec.Code != http.StatusOK {
		t.Errorf("import 320-char SA: got %d (%s), want 200",
			rec.Code, rec.Body.String())
	}

	// Export refuses a stored overlong SA file the same way.
	resetAuthLimitersForTest()
	cfg2 := strongTestConfig(t)
	if err := os.MkdirAll(cfg2.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	saPath := filepath.Join(cfg2.CredentialsDir(), "sa.json")
	if err := os.WriteFile(saPath, round29ServiceAccount(round29Email321), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ExportBackup(cfg2).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "invalid client_email") {
		t.Errorf("export 321-char SA: got %d (%s), want 409 invalid client_email",
			rec.Code, rec.Body.String())
	}
	if err := os.WriteFile(saPath, round29ServiceAccount(round29Email320), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	ExportBackup(cfg2).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusOK {
		t.Errorf("export 320-char SA: got %d (%s), want 200",
			rec.Code, rec.Body.String())
	}
}

func TestPrimaryOverlongEmailRejected(t *testing.T) {
	// Settings: 321 rejected, exactly 320 saves.
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	post := func(primary string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{
			"root_folder_id":           "abc",
			"primary_download_account": primary,
			"account_storage_cap_gib":  "13",
			"admin_username":           "admin",
			"settings_version":         cfg.SettingsVersion(),
		})
		req := httptest.NewRequest("POST", "/api/admin/settings",
			strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
		rec := httptest.NewRecorder()
		UpdateSettings(cfg, pool).ServeHTTP(rec, req)
		return rec
	}
	if rec := post(round29Email321); rec.Code != http.StatusBadRequest {
		t.Errorf("settings primary 321: got %d (%s), want 400",
			rec.Code, rec.Body.String())
	}
	if cfg.PrimaryDownloadAccount() != "" {
		t.Errorf("overlong primary stored: %q", cfg.PrimaryDownloadAccount())
	}
	if rec := post(round29Email320); rec.Code != http.StatusOK {
		t.Errorf("settings primary 320: got %d (%s), want 200",
			rec.Code, rec.Body.String())
	}
	if cfg.PrimaryDownloadAccount() != round29Email320 {
		t.Errorf("stored primary = %q, want the 320-char address",
			cfg.PrimaryDownloadAccount())
	}

	// Backup validation: same boundary.
	for _, tc := range []struct {
		primary string
		wantErr bool
	}{
		{round29Email321, true},
		{round29Email320, false},
		{"", false},
	} {
		var backup backupFile
		body := validBackupJSON(t, map[string]interface{}{
			"primary_download_account": tc.primary,
		}, "")
		if err := json.Unmarshal([]byte(body), &backup); err != nil {
			t.Fatal(err)
		}
		_, err := validateBackup(&backup)
		if tc.wantErr && (err == nil ||
			!strings.Contains(err.Error(), "primary_download_account is invalid")) {
			t.Errorf("backup primary %d chars: err = %v, want invalid refusal",
				len(tc.primary), err)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("backup primary %d chars rejected: %v", len(tc.primary), err)
		}
	}
}
