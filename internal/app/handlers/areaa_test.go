package handlers

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
	"drivestash/internal/app/middleware"
)

// settingsPayload builds a full settings form from the live snapshot,
// applying overrides, with the current form-load version.
func settingsPayload(cfg *config.Config, overrides map[string]string) string {
	s := cfg.SettingsSnapshot()
	fields := map[string]string{
		"root_folder_id":           s.RootFolderID,
		"primary_download_account": s.PrimaryDownloadAccount,
		"account_storage_cap_gib":  fmt.Sprint(float64(s.AccountStorageCapBytes) / 1073741824),
		"admin_username":           s.AdminUsername,
		"admin_domain_only":        fmt.Sprint(s.AdminDomainOnly),
		"client_id":                s.ClientID,
		"redirect_uri":             s.RedirectURI,
		"backend_url":              s.BackendURL,
		"auth_url":                 s.AuthURL,
		"settings_version":         cfg.SettingsVersion(),
	}
	for k, v := range overrides {
		fields[k] = v
	}
	data, _ := json.Marshal(fields)
	return string(data)
}

func postSettings(cfg *config.Config, pool *drive.Pool, body, stepUpPassword, stepUpTOTP string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/api/admin/settings", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if stepUpPassword != "" {
		req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(stepUpPassword)))
	}
	if stepUpTOTP != "" {
		req.Header.Set("X-Step-Up-Totp", stepUpTOTP)
	}
	rec := httptest.NewRecorder()
	UpdateSettings(cfg, pool).ServeHTTP(rec, req)
	return rec
}

// Every auth/routing/pool-affecting settings field requires step-up.
func TestSettingsSensitiveFieldsRequireStepUp(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	mutations := []map[string]string{
		{"root_folder_id": "otherroot"},
		{"primary_download_account": "a@example.com"},
		{"account_storage_cap_gib": "14"},
		// admin_domain_only flip is covered separately: without
		// APP_DOMAIN it is now a 400 before step-up (round 13 M3).
		{"backend_url": "https://api.example.com"},
		{"auth_url": "https://auth.example.com"},
		{"client_id": "x.apps.googleusercontent.com"},
		{"redirect_uri": "https://example.com/cb"},
		{"client_secret": "new-client-secret"},
	}
	for _, mutation := range mutations {
		body := settingsPayload(cfg, mutation)
		if rec := postSettings(cfg, pool, body, "", ""); rec.Code != http.StatusForbidden ||
			!strings.Contains(rec.Body.String(), "step_up_required") {
			t.Fatalf("mutation %v without step-up: got %d (%s), want 403 step_up_required",
				mutation, rec.Code, rec.Body.String())
		}
		if rec := postSettings(cfg, pool, body, testAdminPassword, ""); rec.Code != http.StatusOK {
			t.Fatalf("mutation %v with step-up: got %d (%s)", mutation, rec.Code, rec.Body.String())
		}
	}
	// Settings changes are audit-logged.
	raw, err := os.ReadFile(filepath.Join(cfg.CredentialsDir(), "audit.log"))
	if err != nil || !strings.Contains(string(raw), "settings_updated") {
		t.Fatalf("settings_updated audit missing: %v", err)
	}
	// GET returns the version + ETag the save must echo.
	rec := httptest.NewRecorder()
	GetSettings(cfg).ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/settings", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"settings_version":"`+cfg.SettingsVersion()+`"`) ||
		rec.Header().Get("ETag") == "" {
		t.Fatalf("GET settings version/etag missing: %d %s etag=%q", rec.Code, rec.Body.String(), rec.Header().Get("ETag"))
	}
}

func enableTOTPForTest(t *testing.T, cfg *config.Config) string {
	t.Helper()
	secret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	// Enrollment counter one step back so the current code is fresh.
	if _, err := cfg.EnableTOTP(secret, time.Now().Unix()/30-1); err != nil {
		t.Fatal(err)
	}
	return secret
}

// A stale form is a real 409 and does not burn the TOTP code; the
// same code then works with the fresh version. Password change needs
// both factors.
func TestSettingsStaleVersion409AndTOTPNotConsumed(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	secret := enableTOTPForTest(t, cfg)
	code, err := crypto.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	staleBody := settingsPayload(cfg, map[string]string{"admin_password": "new-password-123"})
	// Concurrent change after the form load.
	s := cfg.SettingsSnapshot()
	s.RootFolderID = "concurrent-root"
	if err := cfg.ApplySettings(s); err != nil {
		t.Fatal(err)
	}
	if rec := postSettings(cfg, pool, staleBody, testAdminPassword, code); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "settings_conflict") {
		t.Fatalf("stale save: got %d (%s), want 409 settings_conflict", rec.Code, rec.Body.String())
	}
	// Password change with only one factor is refused (fresh version).
	freshBody := settingsPayload(cfg, map[string]string{"admin_password": "new-password-123"})
	if rec := postSettings(cfg, pool, freshBody, testAdminPassword, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("password change password-only: got %d (%s), want 403", rec.Code, rec.Body.String())
	}
	if rec := postSettings(cfg, pool, freshBody, "", code); rec.Code != http.StatusForbidden {
		t.Fatalf("password change totp-only: got %d (%s), want 403", rec.Code, rec.Body.String())
	}
	// Both factors with the same (unconsumed) code succeeds.
	if rec := postSettings(cfg, pool, freshBody, testAdminPassword, code); rec.Code != http.StatusOK {
		t.Fatalf("password change both factors: got %d (%s)", rec.Code, rec.Body.String())
	}
	if !crypto.CompareHashPassword(cfg.AdminPasswordHash(), "new-password-123") {
		t.Fatal("password not changed")
	}
}

func TestDeleteAccountStepUpAndAudit(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	aead, _ := crypto.NewSecretAEAD(cfg.TokenKey())
	enc, _ := crypto.EncryptSecret(aead, "refresh-value")
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	if err := os.WriteFile(tokensPath, []byte(`{"a@example.com":{"refresh_token":"`+enc+`","scopes":["https://www.googleapis.com/auth/drive"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	del := func(stepUp string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("DELETE", "/api/storage/accounts/a@example.com", nil)
		req.SetPathValue("email", "a@example.com")
		if stepUp != "" {
			req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(stepUp)))
		}
		rec := httptest.NewRecorder()
		DeleteAccount(cfg, pool).ServeHTTP(rec, req)
		return rec
	}
	if rec := del(""); rec.Code != http.StatusForbidden {
		t.Fatalf("delete without step-up: got %d (%s), want 403", rec.Code, rec.Body.String())
	}
	if rec := del(testAdminPassword); rec.Code != http.StatusOK {
		t.Fatalf("delete with step-up: got %d (%s)", rec.Code, rec.Body.String())
	}
	raw, _ := os.ReadFile(filepath.Join(cfg.CredentialsDir(), "audit.log"))
	if !strings.Contains(string(raw), "account_removed") {
		t.Fatal("account_removed audit missing")
	}
	data, _ := os.ReadFile(tokensPath)
	if strings.Contains(string(data), "a@example.com") {
		t.Fatalf("account still in token store: %s", data)
	}
}

func TestLogoutRevokesOnlyThatToken(t *testing.T) {
	cfg := strongTestConfig(t)
	tokenA, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	tokenB, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	if tokenA == tokenB {
		t.Fatal("session tokens are not unique (no jti?)")
	}
	req := httptest.NewRequest("POST", "/api/auth/logout", nil)
	req.Header.Set("Authorization", "Bearer "+tokenA)
	rec := httptest.NewRecorder()
	Logout(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout: got %d (%s)", rec.Code, rec.Body.String())
	}
	guarded := middleware.RequireAuth(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for name, tc := range map[string]struct {
		token string
		want  int
	}{"revoked": {tokenA, http.StatusUnauthorized}, "other session": {tokenB, http.StatusOK}} {
		req := httptest.NewRequest("GET", "/api/auth/me", nil)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s token after logout: got %d, want %d", name, rec.Code, tc.want)
		}
	}
}

func TestGlobalAuthBudgetBoundsLoginAndStepUp(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	// Exhaust the global budget as distributed failures would.
	for i := 0; i < globalAuthMaxFailures; i++ {
		if _, ok := globalAuthBudget.reserve("198.51.100.99"); !ok {
			t.Fatalf("budget exhausted early at %d", i)
		}
	}
	// Login is refused before bcrypt, even with correct credentials.
	req := httptest.NewRequest("POST", "/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+testAdminPassword+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	Login(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("login over global budget: got %d (%s), want 429", rec.Code, rec.Body.String())
	}
	// Step-up likewise.
	rec = httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "step_up_rate_limited") {
		t.Fatalf("step-up over global budget: got %d (%s), want 429 step_up_rate_limited", rec.Code, rec.Body.String())
	}
	// Missing proof is still just a prompt, not a failure.
	resetAuthLimitersForTest()
	for i := 0; i < stepUpMaxFailures+5; i++ {
		rec = httptest.NewRecorder()
		ExportBackup(cfg).ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/backup", nil))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
			t.Fatalf("prompt %d: got %d (%s)", i, rec.Code, rec.Body.String())
		}
	}
	// Prompts did not burn the per-IP step-up budget.
	rec = httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("export after prompts: got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestExportUnrestorableFailsLoudly(t *testing.T) {
	resetAuthLimitersForTest()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	hash, err := crypto.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oauth_config.json")
	content := fmt.Sprintf(`{"secret_key":"353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a","token_encryption_key":"short2","root_folder_id":"abc","admin_username":"admin","admin_password_hash":%q}`, hash)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "backup_not_restorable") {
		t.Fatalf("export of unrestorable config: got %d (%s), want 409 backup_not_restorable", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Disposition") != "" {
		t.Fatal("unrestorable backup was offered as a download")
	}
}

var testServiceAccountJSON = testServiceAccountJSONFor("sa@example.com")

func TestBackupServiceAccountRoundTrip(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	saPath := filepath.Join(cfg.CredentialsDir(), "sa1.json")
	if err := os.WriteFile(saPath, []byte(testServiceAccountJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("export: got %d (%s)", rec.Code, rec.Body.String())
	}
	exported := rec.Body.String()
	var backup backupFile
	if err := json.Unmarshal([]byte(exported), &backup); err != nil {
		t.Fatal(err)
	}
	if _, ok := backup.ServiceAccounts["sa1.json"]; !ok {
		t.Fatalf("service account missing from backup: %s", exported)
	}
	// Replace the SA set with a different account, then restore.
	if err := os.Remove(saPath); err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(testServiceAccountJSON, "sa@example.com", "other@example.com", 1)
	otherPath := filepath.Join(cfg.CredentialsDir(), "other.json")
	if err := os.WriteFile(otherPath, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", exported))
	if rec.Code != http.StatusOK {
		t.Fatalf("import: got %d (%s)", rec.Code, rec.Body.String())
	}
	data, err := os.ReadFile(saPath)
	if err != nil || !strings.Contains(string(data), "sa@example.com") {
		t.Fatalf("service account not restored: %v %s", err, data)
	}
	if _, err := os.Stat(otherPath); !os.IsNotExist(err) {
		t.Fatal("replaced service account file still present after restore")
	}
}

func TestBackupImportOldFormatKeepsServiceAccountsWithWarning(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	saPath := filepath.Join(cfg.CredentialsDir(), "sa1.json")
	if err := os.WriteFile(saPath, []byte(testServiceAccountJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", validBackupJSON(t, nil, "")))
	if rec.Code != http.StatusOK {
		t.Fatalf("import old-format backup: got %d (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "service accounts") {
		t.Fatalf("no warning about kept service accounts: %s", rec.Body.String())
	}
	if _, err := os.Stat(saPath); err != nil {
		t.Fatal("existing service account removed by old-format backup")
	}
}

func TestBackupUnknownTokenFieldPreserved(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	aead, _ := crypto.NewSecretAEAD(cfg.TokenKey())
	enc, _ := crypto.EncryptSecret(aead, "refresh-value")
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	record := `{"a@example.com":{"refresh_token":"` + enc + `","scopes":["https://www.googleapis.com/auth/drive"],"future_field":{"x":1}}}`
	if err := os.WriteFile(tokensPath, []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("export with unknown token field: got %d (%s)", rec.Code, rec.Body.String())
	}
	exported := rec.Body.String()
	if err := os.Remove(tokensPath); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", exported))
	if rec.Code != http.StatusOK {
		t.Fatalf("import with unknown token field: got %d (%s)", rec.Code, rec.Body.String())
	}
	data, _ := os.ReadFile(tokensPath)
	if !strings.Contains(string(data), "future_field") {
		t.Fatalf("unknown token field lost: %s", data)
	}
}

// Rollback after a failed import must not seal the previous (plaintext)
// tokens under the imported key.
func TestBackupRollbackDoesNotSealOldTokensUnderImportedKey(t *testing.T) {
	resetAuthLimitersForTest()
	prevKey := "prev-token-key-0123456789abcdef00"
	t.Setenv("TOKEN_ENCRYPTION_KEY", prevKey)
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	hash, err := crypto.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oauth_config.json")
	content := fmt.Sprintf(`{"secret_key":"prev-secret-key-0123456789abcdef","token_encryption_key":%q,"root_folder_id":"abc","admin_username":"admin","admin_password_hash":%q}`, prevKey, hash)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	prevTokens := `{"old@example.com":{"refresh_token":"old-plaintext-refresh","scopes":["https://www.googleapis.com/auth/drive"]}}`
	if err := os.WriteFile(tokensPath, []byte(prevTokens), 0o600); err != nil {
		t.Fatal(err)
	}
	// Backup sealed under a different token key: the env key would
	// override it after reload and make restored records unreadable,
	// so the import preflight must refuse before touching anything
	// (previously this was discovered mid-replacement and rolled
	// back; the old tokens must still never be sealed under the
	// imported key).
	backupKey := "eb0106552b748dd873241cf72f319034e6bece6117616f27dc74a200bdf7fe9b"
	aead, _ := crypto.NewSecretAEAD(backupKey)
	enc, _ := crypto.EncryptSecret(aead, "new-refresh")
	tokens := `{"new@example.com":{"refresh_token":"` + enc + `","scopes":["https://www.googleapis.com/auth/drive"]}}`
	body := validBackupJSON(t, map[string]interface{}{"token_encryption_key": backupKey}, tokens)
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "env_token_key_mismatch") {
		t.Fatalf("import should be refused in preflight: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.SecretKey() != "prev-secret-key-0123456789abcdef" {
		t.Fatalf("config not rolled back: secret=%q", cfg.SecretKey())
	}
	// The old refresh token must still be readable under the PREVIOUS
	// key (pool load may have sealed the plaintext, but only under
	// the previous key — never the imported one).
	data, _ := os.ReadFile(tokensPath)
	var records map[string]drive.TokenRecord
	if err := json.Unmarshal(data, &records); err != nil {
		t.Fatal(err)
	}
	recOld, ok := records["old@example.com"]
	if !ok {
		t.Fatalf("old account lost in rollback: %s", data)
	}
	if strings.HasPrefix(recOld.RefreshToken, crypto.EncPrefix) {
		prevAEAD, _ := crypto.NewSecretAEAD(prevKey)
		plain, err := crypto.DecryptSecret(prevAEAD, recOld.RefreshToken)
		if err != nil || plain != "old-plaintext-refresh" {
			t.Fatalf("old token sealed under wrong key: plain=%q err=%v", plain, err)
		}
	} else if recOld.RefreshToken != "old-plaintext-refresh" {
		t.Fatalf("old token mangled: %q", recOld.RefreshToken)
	}
}

func TestAdminDomainOnlyIPv6Loopback(t *testing.T) {
	for host, want := range map[string]bool{
		"": true, "localhost": true, "127.0.0.1": true, "[::1]": true,
		"::1": true, "127.0.0.2": true, "dev.localhost": true,
		"example.com": false, "192.168.1.1": false,
	} {
		if got := isLocalHost(host); got != want {
			t.Errorf("isLocalHost(%q) = %v, want %v", host, got, want)
		}
	}
	resetAuthLimitersForTest()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	hash, _ := crypto.HashPassword(testAdminPassword)
	path := filepath.Join(dir, "oauth_config.json")
	content := fmt.Sprintf(`{"secret_key":"353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a","token_encryption_key":"368301c2b7276bc34a983b3db7737af6cf03bb8826bd6365ef02143560e51f91","admin_username":"admin","admin_password_hash":%q,"admin_domain_only":true}`, hash)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	login := func(host string) int {
		req := httptest.NewRequest("POST", "/api/auth/login",
			strings.NewReader(`{"username":"admin","password":"`+testAdminPassword+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Host = host
		rec := httptest.NewRecorder()
		Login(cfg).ServeHTTP(rec, req)
		return rec.Code
	}
	if code := login("[::1]:3098"); code != http.StatusForbidden {
		t.Fatalf("login via [::1] with admin_domain_only: got %d, want 403", code)
	}
	if code := login("example.com"); code != http.StatusOK {
		t.Fatalf("login via domain: got %d, want 200", code)
	}
}

// Backup export/import require BOTH step-up factors when TOTP is
// enabled; the code is consumed inside the backup locks (no
// deadlock) and cannot be replayed.
func TestBackupExportImportWithTOTPStepUp(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	secret := enableTOTPForTest(t, cfg)
	code, err := crypto.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	export := func(password, totp string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/api/admin/backup", nil)
		// Confirmed plaintext export (the confirmation gate has
		// its own test); this test pins the TOTP step-up.
		req.Header.Set(backupPlaintextConfirmHeader, backupPlaintextConfirmValue)
		if password != "" {
			req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(password)))
		}
		if totp != "" {
			req.Header.Set("X-Step-Up-Totp", totp)
		}
		rec := httptest.NewRecorder()
		ExportBackup(cfg).ServeHTTP(rec, req)
		return rec
	}
	// Either factor alone is a step_up_required prompt and does
	// not consume the code.
	if rec := export("", code); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("export TOTP-only: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}
	if rec := export(testAdminPassword, ""); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("export password-only: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}
	rec := export(testAdminPassword, code)
	if rec.Code != http.StatusOK {
		t.Fatalf("export both factors: got %d (%s)", rec.Code, rec.Body.String())
	}
	exported := rec.Body.String()
	// Replay of the same code for import is refused even with the
	// password.
	req := httptest.NewRequest("POST", "/api/admin/backup", strings.NewReader(exported))
	req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
	req.Header.Set("X-Step-Up-Totp", code)
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("import with replayed TOTP: got %d (%s), want 403", rec.Code, rec.Body.String())
	}
	// Next step's code with the password works; TOTP-only does not.
	code, _ = crypto.TOTPCode(secret, time.Now().Add(30*time.Second))
	req = httptest.NewRequest("POST", "/api/admin/backup", strings.NewReader(exported))
	req.Header.Set("X-Step-Up-Totp", code)
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("import TOTP-only: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest("POST", "/api/admin/backup", strings.NewReader(exported))
	req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
	req.Header.Set("X-Step-Up-Totp", code)
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("import both factors: got %d (%s)", rec.Code, rec.Body.String())
	}
}
