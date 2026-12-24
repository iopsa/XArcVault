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
)

// round31ConfigWithPassword builds a loadable config whose admin password
// is password, with routing/pool fields populated for redaction
// checks.
func round31ConfigWithPassword(t *testing.T, password string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	hash, err := crypto.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oauth_config.json")
	content := fmt.Sprintf(`{"secret_key":"353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a","token_encryption_key":"368301c2b7276bc34a983b3db7737af6cf03bb8826bd6365ef02143560e51f91","root_folder_id":"rootfolder123","primary_download_account":"primary@example.com","client_id":"123-abc.apps.googleusercontent.com","redirect_uri":"https://panel.example.com/api/auth/google/callback","backend_url":"https://api.example.com","auth_url":"https://auth.example.com","admin_username":"admin","admin_password_hash":%q}`, hash)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func loginAs(cfg *config.Config, password, remote string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/api/auth/login",
		strings.NewReader(`{"password":`+strconvQuote(password)+`}`))
	req.Header.Set("Content-Type", "application/json")
	if remote != "" {
		req.RemoteAddr = remote
	}
	rec := httptest.NewRecorder()
	Login(cfg).ServeHTTP(rec, req)
	return rec
}

func strconvQuote(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}

// M2: ChangeMe is rejected as a new password even when the
// must-change gate is not active.
func TestSettingsRejectsDefaultPasswordAlways(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	body := settingsPayload(cfg, map[string]string{"admin_password": "ChangeMe"})
	if rec := postSettings(cfg, pool, body, testAdminPassword, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("setting ChangeMe outside gate: got %d (%s), want 400", rec.Code, rec.Body.String())
	}
	if rec := loginAs(cfg, testAdminPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("original password after rejected change: got %d (%s)", rec.Code, rec.Body.String())
	}
}

// M3 + lows: GET settings redacts routing/pool fields under
// must-change, and the forced save succeeds with the redacted
// (blank/invalid) pinned fields, preserving stored values and
// pinning client_secret.
func TestGetSettingsRedactsUnderMustChangeAndForcedSavePins(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := round31ConfigWithPassword(t, testAdminPassword)
	pool := drive.NewPool(cfg)
	if err := cfg.MarkMustChangePassword(); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	GetSettings(cfg).ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/settings", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("get settings: got %d (%s)", rec.Code, rec.Body.String())
	}
	var got settingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.RootFolderID != "" || got.PrimaryDownloadAccount != "" || got.ClientID != "" ||
		got.RedirectURI != "" || got.BackendURL != "" || got.AuthURL != "" {
		t.Fatalf("settings not redacted under must-change: %+v", got)
	}
	if !got.MustChangePassword || got.SettingsVersion == "" {
		t.Fatalf("must_change/version missing: %+v", got)
	}
	// Forced save submitting the redacted form plus junk pinned
	// values: only the password may change.
	body := settingsPayload(cfg, map[string]string{
		"admin_password":           "brand-new-password-2",
		"root_folder_id":           "",
		"primary_download_account": "not-an-email",
		"account_storage_cap_gib":  "junk",
		"client_id":                "not-google",
		"client_secret":            "attacker-secret",
		"redirect_uri":             "http://insecure.example.com/cb",
		"backend_url":              "://junk",
		"auth_url":                 "://junk",
		"admin_domain_only":        "maybe",
	})
	if rec := postSettings(cfg, pool, body, testAdminPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("forced save with redacted pinned fields: got %d (%s)", rec.Code, rec.Body.String())
	}
	s := cfg.SettingsSnapshot()
	if s.RootFolderID != "rootfolder123" || s.PrimaryDownloadAccount != "primary@example.com" ||
		s.ClientID != "123-abc.apps.googleusercontent.com" || s.ClientSecret != "" ||
		s.BackendURL != "https://api.example.com" || s.AuthURL != "https://auth.example.com" {
		t.Fatalf("pinned fields changed during forced save: %+v", s)
	}
	if cfg.MustChangePassword() {
		t.Fatal("must-change still set after forced save")
	}
}

// H2/M5: a legacy ChangeMe login flags must-change, is gated, and
// earns no success-IP exemption.
func TestLegacyChangeMeLoginFlagsAndNoSuccessIP(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := round31ConfigWithPassword(t, "ChangeMe")
	rec := loginAs(cfg, "ChangeMe", "192.0.2.55:1234")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"must_change_password":true`) {
		t.Fatalf("legacy ChangeMe login: got %d (%s)", rec.Code, rec.Body.String())
	}
	if !cfg.MustChangePassword() {
		t.Fatal("must-change flag not persisted after legacy login")
	}
	globalAuthBudget.mu.Lock()
	_, exempt := globalAuthBudget.successIPs["192.0.2.55"]
	globalAuthBudget.mu.Unlock()
	if exempt {
		t.Fatal("default-password login recorded a success-IP exemption")
	}
}

// H2 fail-closed: with the config file unwritable, a ChangeMe
// login is still gated (config load-time override), never an
// ungated session; and the handler-level override alone gates
// until a settings password change clears it.
func TestLegacyChangeMeLoginPersistFailureFailClosed(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := round31ConfigWithPassword(t, "ChangeMe")
	// Make persist fail: replace the config file with a non-empty
	// directory so the atomic rename cannot land.
	path := cfg.ConfigPath()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "blocker"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := loginAs(cfg, "ChangeMe", "192.0.2.56:1234")
	// Either refused outright (500, flag persist failed at login)
	// or issued strictly gated — never a plain ungated session.
	if rec.Code == http.StatusOK &&
		!strings.Contains(rec.Body.String(), `"must_change_password":true`) {
		t.Fatalf("ungated ChangeMe session issued: %d (%s)", rec.Code, rec.Body.String())
	}
	if rec.Code != http.StatusOK && rec.Code != http.StatusInternalServerError {
		t.Fatalf("persist-failure login: got %d (%s)", rec.Code, rec.Body.String())
	}
	if !mustChangeEffective(cfg) {
		t.Fatal("must-change not effective after ChangeMe login with unwritable config")
	}
	gate := MustChangePasswordGate(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	grec := httptest.NewRecorder()
	gate.ServeHTTP(grec, httptest.NewRequest("GET", "/api/files", nil))
	if grec.Code != http.StatusForbidden {
		t.Fatalf("gate under override: got %d, want 403", grec.Code)
	}

	// Handler-level override alone (config flag clear) gates and
	// is discharged by a settings password change.
	resetAuthLimitersForTest()
	cfg2 := strongTestConfig(t)
	pool := drive.NewPool(cfg2)
	mustChangeOverride.Store(true)
	grec = httptest.NewRecorder()
	MustChangePasswordGate(cfg2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(grec, httptest.NewRequest("GET", "/api/files", nil))
	if grec.Code != http.StatusForbidden {
		t.Fatalf("gate under handler override: got %d, want 403", grec.Code)
	}
	body := settingsPayload(cfg2, map[string]string{"admin_password": "brand-new-password-3"})
	if rec := postSettings(cfg2, pool, body, testAdminPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("forced save under handler override: got %d (%s)", rec.Code, rec.Body.String())
	}
	if mustChangeOverride.Load() || mustChangeEffective(cfg2) {
		t.Fatal("handler override not cleared by password change")
	}
}

// M6: OAuth callback refuses under must-change before storing.
func TestOAuthCallbackMustChangeForbidden(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := cfg.MarkMustChangePassword(); err != nil {
		t.Fatal(err)
	}
	snap := cfg.AuthSnapshot()
	token, err := crypto.SignAdmin(snap.SecretKey, time.Hour, snap.SessionVersion)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/auth/google/callback?code=abc&state=xyz", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	OAuthCallback(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("callback under must-change: got %d (%s), want 403", rec.Code, rec.Body.String())
	}
}

// M7: IPv6 step-up failures and success IPs bucket by /64.
func TestAuthBucketingIPv6Slash64(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	for i := 0; i < stepUpMaxFailures; i++ {
		if _, ok := globalStepUpLimiter.reserve("2001:db8:1:2::1"); !ok {
			t.Fatalf("step-up reserve %d refused early", i)
		}
	}
	if _, ok := globalStepUpLimiter.reserve("2001:db8:1:2:ffff::99"); ok {
		t.Fatal("same /64 minted a fresh step-up bucket")
	}
	if _, ok := globalStepUpLimiter.reserve("2001:db8:1:3::1"); !ok {
		t.Fatal("different /64 refused")
	}
	recordAuthSuccessIP("2001:db8:9:9::1")
	if _, ok := globalAuthBudget.reserve("2001:db8:9:9:abcd::2"); !ok {
		t.Fatal("same-/64 success IP not exempt")
	}
	// Exempt reserve takes no slot.
	globalAuthBudget.mu.Lock()
	hits := len(globalAuthBudget.hits)
	globalAuthBudget.mu.Unlock()
	if hits != 0 {
		t.Fatalf("exempt reserve recorded %d hits", hits)
	}
}

// Backup lows/M1b: weak passphrase refused at export; envelope
// import demands step-up before decryption; prepared journal
// blocks import; argon2 semaphore saturation answers 503.
func TestBackupPassphraseWeakAndImportOrdering(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)

	// Weak (repetitive) passphrase export.
	req := stepUpReq("GET", "/api/admin/backup", "")
	req.Header.Set(backupPassphraseHeader,
		base64.StdEncoding.EncodeToString([]byte("aaaaaaaaaaaa")))
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "backup_passphrase_too_weak") {
		t.Fatalf("weak passphrase export: got %d (%s)", rec.Code, rec.Body.String())
	}

	// Encrypted export with a real passphrase.
	req = stepUpReq("GET", "/api/admin/backup", "")
	req.Header.Set(backupPassphraseHeader,
		base64.StdEncoding.EncodeToString([]byte("correct backup passphrase")))
	rec = httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("encrypted export: got %d (%s)", rec.Code, rec.Body.String())
	}
	envelope := rec.Body.String()

	// Import with WRONG passphrase but NO step-up: step-up is
	// demanded first (no argon2 work, no decryption oracle).
	ireq := httptest.NewRequest("POST", "/api/admin/backup", strings.NewReader(envelope))
	ireq.Header.Set(backupPassphraseHeader,
		base64.StdEncoding.EncodeToString([]byte("wrong backup passphrase")))
	irec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(irec, ireq)
	if irec.Code != http.StatusForbidden ||
		!strings.Contains(irec.Body.String(), "step_up_required") {
		t.Fatalf("envelope import without step-up: got %d (%s), want 403 step_up_required",
			irec.Code, irec.Body.String())
	}

	// Prepared journal blocks import before step-up.
	journalPath := config.ImportJournalPath(cfg.ConfigPath())
	if err := os.WriteFile(journalPath, []byte(`{"version":1,"phase":"prepared"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ireq = stepUpReq("POST", "/api/admin/backup", envelope)
	ireq.Header.Set(backupPassphraseHeader,
		base64.StdEncoding.EncodeToString([]byte("correct backup passphrase")))
	irec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(irec, ireq)
	if irec.Code != http.StatusConflict ||
		!strings.Contains(irec.Body.String(), "import_journal_pending") {
		t.Fatalf("import with prepared journal: got %d (%s), want 409", irec.Code, irec.Body.String())
	}
	if err := os.Remove(journalPath); err != nil {
		t.Fatal(err)
	}

	// Argon2 semaphore saturated: import answers 503 backup_busy
	// instead of deriving.
	backupArgon2Sem <- struct{}{}
	backupArgon2Sem <- struct{}{}
	oldWait := backupArgon2Wait
	backupArgon2Wait = 50 * time.Millisecond
	defer func() {
		backupArgon2Wait = oldWait
		<-backupArgon2Sem
		<-backupArgon2Sem
	}()
	ireq = stepUpReq("POST", "/api/admin/backup", envelope)
	ireq.Header.Set(backupPassphraseHeader,
		base64.StdEncoding.EncodeToString([]byte("correct backup passphrase")))
	irec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(irec, ireq)
	if irec.Code != http.StatusServiceUnavailable ||
		!strings.Contains(irec.Body.String(), "backup_busy") {
		t.Fatalf("import with saturated argon2 semaphore: got %d (%s), want 503",
			irec.Code, irec.Body.String())
	}
}
