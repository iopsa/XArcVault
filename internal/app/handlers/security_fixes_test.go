package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
	"drivestash/internal/app/middleware"
)

// #2: routing/credential settings fields require BOTH factors when
// TOTP is enabled; a cap-only change keeps either-factor step-up.
func TestSettingsRoutingFieldsRequireBothFactors(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	secret := enableTOTPForTest(t, cfg)
	code, err := crypto.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rootBody := settingsPayload(cfg, map[string]string{"root_folder_id": "otherroot123"})
	if rec := postSettings(cfg, pool, rootBody, testAdminPassword, ""); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("root change password-only: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}
	if rec := postSettings(cfg, pool, rootBody, "", code); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("root change TOTP-only: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}
	if rec := postSettings(cfg, pool, rootBody, testAdminPassword, code); rec.Code != http.StatusOK {
		t.Fatalf("root change both factors: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	// Cap-only: either factor (password alone) still suffices.
	capBody := settingsPayload(cfg, map[string]string{"account_storage_cap_gib": "14"})
	if rec := postSettings(cfg, pool, capBody, testAdminPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("cap-only change password-only: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
}

// #3: service-account private_key must be a real PEM RSA key and
// token_uri must be pinned to a Google token endpoint.
func TestValidateServiceAccountsKeyAndTokenURI(t *testing.T) {
	sa := func(mut func(map[string]string)) map[string]json.RawMessage {
		fields := map[string]string{
			"type":         "service_account",
			"private_key":  testSAPrivateKeyPEM,
			"client_email": "sa@example.com",
			"token_uri":    "https://oauth2.googleapis.com/token",
		}
		if mut != nil {
			mut(fields)
		}
		raw, _ := json.Marshal(fields)
		return map[string]json.RawMessage{"sa.json": raw}
	}
	if err := validateServiceAccounts(sa(nil)); err != nil {
		t.Fatalf("valid SA rejected: %v", err)
	}
	if err := validateServiceAccounts(sa(func(f map[string]string) {
		f["token_uri"] = "https://www.googleapis.com/oauth2/v4/token"
	})); err != nil {
		t.Fatalf("legacy Google token_uri rejected: %v", err)
	}
	cases := map[string]func(map[string]string){
		"fake key body": func(f map[string]string) {
			f["private_key"] = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"
		},
		"placeholder key": func(f map[string]string) {
			f["private_key"] = "-----BEGIN PRIVATE KEY-----\nYOUR_PRIVATE_KEY\n-----END PRIVATE KEY-----\n"
		},
		"trailing data": func(f map[string]string) {
			f["private_key"] = testSAPrivateKeyPEM + "extra"
		},
		"evil token_uri": func(f map[string]string) {
			f["token_uri"] = "https://evil.example.com/token"
		},
		"http token_uri": func(f map[string]string) {
			f["token_uri"] = "http://oauth2.googleapis.com/token"
		},
		"missing token_uri": func(f map[string]string) {
			delete(f, "token_uri")
		},
		"google lookalike": func(f map[string]string) {
			f["token_uri"] = "https://oauth2.googleapis.com.evil.example.com/token"
		},
	}
	for name, mut := range cases {
		if err := validateServiceAccounts(sa(mut)); err == nil {
			t.Errorf("%s: validateServiceAccounts succeeded, want refusal", name)
		}
	}
}

// #13: import with missing/null tokens preserves existing accounts
// (re-sealed under the restored key); explicit empty deletes them.
func TestImportMissingTokensPreservesAccounts(t *testing.T) {
	for _, variant := range []string{"missing", "null"} {
		t.Run(variant, func(t *testing.T) {
			resetAuthLimitersForTest()
			cfg := strongTestConfig(t)
			pool := drive.NewPool(cfg)
			if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
				t.Fatal(err)
			}
			aead, _ := crypto.NewSecretAEAD(cfg.TokenKey())
			enc, _ := crypto.EncryptSecret(aead, "refresh-value")
			tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
			record := `{"a@example.com":{"refresh_token":"` + enc + `","scopes":["https://www.googleapis.com/auth/drive"]}}`
			if err := os.WriteFile(tokensPath, []byte(record), 0o600); err != nil {
				t.Fatal(err)
			}
			// Backup config carries a DIFFERENT token key than the
			// live one: preservation must re-seal, not orphan.
			body := validBackupJSON(t, nil, "")
			var backup map[string]json.RawMessage
			if err := json.Unmarshal([]byte(body), &backup); err != nil {
				t.Fatal(err)
			}
			if variant == "missing" {
				delete(backup, "tokens")
			} else {
				backup["tokens"] = json.RawMessage("null")
			}
			raw, _ := json.Marshal(backup)
			rec := httptest.NewRecorder()
			ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", string(raw)))
			if rec.Code != http.StatusOK {
				t.Fatalf("import %s tokens: got %d (%s), want 200", variant, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "existing OAuth accounts were kept") {
				t.Fatalf("no preservation warning: %s", rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), `"accounts":1`) {
				t.Fatalf("accounts count not preserved: %s", rec.Body.String())
			}
			// Account still readable under the restored key.
			tokens := pool.ReadTokens()
			if got, ok := tokens["a@example.com"]; !ok || got.RefreshToken != "refresh-value" {
				t.Fatalf("preserved account unreadable after import: %+v", tokens)
			}
			data, _ := os.ReadFile(tokensPath)
			if strings.Contains(string(data), "refresh-value") {
				t.Fatalf("preserved token stored in plaintext: %s", data)
			}
		})
	}
	// Explicit empty object still replaces with none.
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	aead, _ := crypto.NewSecretAEAD(cfg.TokenKey())
	enc, _ := crypto.EncryptSecret(aead, "refresh-value")
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	if err := os.WriteFile(tokensPath,
		[]byte(`{"a@example.com":{"refresh_token":"`+enc+`","scopes":["https://www.googleapis.com/auth/drive"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", validBackupJSON(t, nil, "{}")))
	if rec.Code != http.StatusOK {
		t.Fatalf("import explicit empty tokens: got %d (%s)", rec.Code, rec.Body.String())
	}
	if got := pool.ReadTokens(); len(got) != 0 {
		t.Fatalf("explicit empty tokens kept accounts: %+v", got)
	}
}

// #4/#14: a stored token record with a case-variant or duplicate
// secret key refuses export and is never rewritten in plaintext.
func TestTokenStoreVariantKeyRefusedEverywhere(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	aead, _ := crypto.NewSecretAEAD(cfg.TokenKey())
	enc, _ := crypto.EncryptSecret(aead, "refresh-value")
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	stored := `{"a@example.com":{"Refresh_Token":"plain-refresh","refresh_token":"` + enc +
		`","scopes":["https://www.googleapis.com/auth/drive"]}}`
	if err := os.WriteFile(tokensPath, []byte(stored), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pool.EnsureTokensEncrypted(); err == nil ||
		!strings.Contains(err.Error(), "Refresh_Token") {
		t.Fatalf("EnsureTokensEncrypted err = %v, want Refresh_Token refusal", err)
	}
	if err := pool.MutateTokens(func(map[string]drive.TokenRecord) error { return nil }); err == nil {
		t.Fatal("MutateTokens rewrote a variant-key store")
	}
	if _, err := pool.ReadTokensErr(); err == nil {
		t.Fatal("ReadTokensErr accepted a variant-key store")
	}
	data, _ := os.ReadFile(tokensPath)
	if string(data) != stored {
		t.Fatalf("variant-key store was rewritten: %s", data)
	}
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "Refresh_Token") {
		t.Fatalf("export variant-key store: got %d (%s), want 409 naming Refresh_Token", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "plain-refresh") {
		t.Fatal("export refusal leaks the plaintext secret")
	}
}

// #14: export refuses duplicate keys inside a stored service
// account, like the import checker.
func TestExportDuplicateServiceAccountKeyRefused(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	sa := testServiceAccountJSONFor("sa@example.com")
	dup := strings.Replace(sa, `"client_email"`, `"private_key":"plain","client_email"`, 1)
	if err := os.WriteFile(filepath.Join(cfg.CredentialsDir(), "sa.json"), []byte(dup), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "private_key") {
		t.Fatalf("export duplicate SA key: got %d (%s), want 409 naming private_key", rec.Code, rec.Body.String())
	}
}

// LOW: download ticket dies with its session (logout denylist and
// session-version bump).
func TestDownloadTicketBoundToSession(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	session, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	issue := func() string {
		req := httptest.NewRequest("POST", "/api/download/file123/ticket", nil)
		req.SetPathValue("file_id", "file123")
		req.Header.Set("Authorization", "Bearer "+session)
		rec := httptest.NewRecorder()
		DownloadTicket(cfg).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("issue ticket: got %d (%s)", rec.Code, rec.Body.String())
		}
		var out struct {
			Ticket string `json:"ticket"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Ticket == "" {
			t.Fatalf("ticket body: %v %s", err, rec.Body.String())
		}
		return out.Ticket
	}
	download := func(ticket string) int {
		handler := middleware.RequireDownloadAuth(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest("GET", "/api/download/file123?ticket="+ticket, nil)
		req.SetPathValue("file_id", "file123")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	ticket := issue()
	if code := download(ticket); code != http.StatusOK {
		t.Fatalf("fresh ticket: got %d, want 200", code)
	}
	// Logout denylists the session jti the ticket carries.
	req := httptest.NewRequest("POST", "/api/auth/logout", nil)
	req.Header.Set("Authorization", "Bearer "+session)
	rec := httptest.NewRecorder()
	Logout(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout: got %d (%s)", rec.Code, rec.Body.String())
	}
	if code := download(ticket); code != http.StatusUnauthorized {
		t.Fatalf("ticket after logout: got %d, want 401", code)
	}
	// A ticket issued under the current version dies on revoke.
	session, err = crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	ticket = issue()
	if code := download(ticket); code != http.StatusOK {
		t.Fatalf("second fresh ticket: got %d, want 200", code)
	}
	if _, err := cfg.BumpSessionVersion(); err != nil {
		t.Fatal(err)
	}
	if code := download(ticket); code != http.StatusUnauthorized {
		t.Fatalf("ticket after session revocation: got %d, want 401", code)
	}
}

// LOW: step-up for revoke-sessions, TOTP setup and OAuth validate.
func TestStepUpRevokeSetupValidate(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)

	rec := httptest.NewRecorder()
	RevokeSessions(cfg).ServeHTTP(rec, httptest.NewRequest("POST", "/api/auth/revoke-sessions", nil))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("revoke without step-up: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}
	sv := cfg.SessionVersion()
	rec = httptest.NewRecorder()
	RevokeSessions(cfg).ServeHTTP(rec, stepUpReq("POST", "/api/auth/revoke-sessions", ""))
	if rec.Code != http.StatusOK || cfg.SessionVersion() != sv+1 {
		t.Fatalf("revoke with step-up: got %d (%s) sv %d->%d", rec.Code, rec.Body.String(), sv, cfg.SessionVersion())
	}

	rec = httptest.NewRecorder()
	TOTPSetup(cfg).ServeHTTP(rec, httptest.NewRequest("POST", "/api/admin/totp/setup", nil))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("totp setup without step-up: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	TOTPSetup(cfg).ServeHTTP(rec, stepUpReq("POST", "/api/admin/totp/setup", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("totp setup with step-up: got %d (%s), want 200", rec.Code, rec.Body.String())
	}

	body := `{"client_id":"bad","client_secret":"","redirect_uri":""}`
	req := httptest.NewRequest("POST", "/api/admin/oauth/validate", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	ValidateOAuth(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("oauth validate without step-up: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	ValidateOAuth(cfg).ServeHTTP(rec, stepUpReq("POST", "/api/admin/oauth/validate", body))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"valid":false`) {
		t.Fatalf("oauth validate with step-up: got %d (%s), want 200 valid=false", rec.Code, rec.Body.String())
	}
}

// LOW: OAuth callback scope gate and root_folder_id import format.
func TestGrantedScopesAndRootFormat(t *testing.T) {
	if msg := grantedScopesError([]string{driveScope}); msg != "" {
		t.Fatalf("drive-only scopes rejected: %s", msg)
	}
	for name, scopes := range map[string][]string{
		"missing":      nil,
		"extra gmail":  {driveScope, "https://www.googleapis.com/auth/gmail.readonly"},
		"drive.file":   {"https://www.googleapis.com/auth/drive.file"},
		"openid extra": {driveScope, "openid"},
	} {
		if msg := grantedScopesError(scopes); msg == "" {
			t.Errorf("%s: grantedScopesError accepted %v", name, scopes)
		}
	}

	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	for _, root := range []string{"bad/root", "has space", strings.Repeat("a", 300)} {
		body := validBackupJSON(t, map[string]interface{}{"root_folder_id": root}, "")
		rec := httptest.NewRecorder()
		ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "root_folder_id") {
			t.Errorf("import root %q: got %d (%s), want 400 root_folder_id", root, rec.Code, rec.Body.String())
		}
	}
	for _, root := range []string{"", rootPlaceholder, "validRoot_123-abc"} {
		body := validBackupJSON(t, map[string]interface{}{"root_folder_id": root}, "")
		rec := httptest.NewRecorder()
		ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
		if rec.Code != http.StatusOK {
			t.Errorf("import root %q: got %d (%s), want 200", root, rec.Code, rec.Body.String())
		}
	}
}
