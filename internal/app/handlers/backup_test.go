package handlers

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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

const testAdminPassword = "correct-horse-battery"

// testSAPrivateKeyPEM is a real 2048-bit RSA key generated once
// for service-account fixtures: backup validation parses the PEM
// and requires a genuine RSA key, so fake "MIIB" bodies no longer
// pass. It is a throwaway test key, never a real credential.
var testSAPrivateKeyPEM = func() string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}()

// testServiceAccountJSONFor builds a service-account credential
// that passes backup validation (real RSA key, Google token_uri).
func testServiceAccountJSONFor(email string) string {
	raw, _ := json.Marshal(map[string]string{
		"type":         "service_account",
		"project_id":   "p",
		"private_key":  testSAPrivateKeyPEM,
		"client_email": email,
		"token_uri":    "https://oauth2.googleapis.com/token",
	})
	return string(raw)
}

// strongTestConfig builds a config whose keys/hash satisfy backup
// validation (>=32-char keys, real bcrypt hash with a known password
// for step-up).
func strongTestConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	hash, err := crypto.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oauth_config.json")
	content := fmt.Sprintf(`{"secret_key":"353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a","token_encryption_key":"368301c2b7276bc34a983b3db7737af6cf03bb8826bd6365ef02143560e51f91","root_folder_id":"abc","admin_username":"admin","admin_password_hash":%q}`, hash)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func stepUpReq(method, target, body string) *http.Request {
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, target, nil)
	} else {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
	if method == "GET" && target == "/api/admin/backup" {
		// Plaintext export needs the explicit contains-secrets
		// confirmation on top of step-up; tests that exercise
		// the refusal build their request by hand instead.
		req.Header.Set(backupPlaintextConfirmHeader, backupPlaintextConfirmValue)
	}
	return req
}

func TestBackupExportImportRoundTrip(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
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
	if err := os.WriteFile(tokensPath,
		[]byte(`{"a@example.com":{"refresh_token":"`+encRefresh+`","scopes":["https://www.googleapis.com/auth/drive"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Export without step-up proof is refused.
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/backup", nil))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("export without step-up: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("export: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "drivestash-backup-") {
		t.Fatalf("export filename missing: %q", cd)
	}
	var backup backupFile
	if err := json.Unmarshal(rec.Body.Bytes(), &backup); err != nil {
		t.Fatalf("export body: %v", err)
	}
	if backup.Version != 1 || len(backup.Tokens) != 1 {
		t.Fatalf("unexpected backup: version=%d tokens=%d", backup.Version, len(backup.Tokens))
	}
	if _, ok := backup.Config["secret_key"]; !ok {
		t.Fatal("backup config missing secret_key")
	}

	// Wipe the token store, then restore from the export. Import
	// without step-up is refused first.
	exported := rec.Body.String()
	if err := os.Remove(tokensPath); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, httptest.NewRequest("POST", "/api/admin/backup", strings.NewReader(exported)))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("import without step-up: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", exported))
	if rec.Code != http.StatusOK {
		t.Fatalf("import: got %d (%s)", rec.Code, rec.Body.String())
	}
	data, err := os.ReadFile(tokensPath)
	if err != nil || !strings.Contains(string(data), "a@example.com") {
		t.Fatalf("token store not restored: %v %s", err, data)
	}
	// .bak copies and the import journal hold secrets: after a
	// verified import they are deleted, not retained.
	if _, err := os.Stat(cfg.ConfigPath() + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("config .bak lingered after successful import (err=%v)", err)
	}
	if _, err := os.Stat(tokensPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("tokens .bak lingered after successful import (err=%v)", err)
	}
	if _, err := os.Stat(config.ImportJournalPath(cfg.ConfigPath())); !os.IsNotExist(err) {
		t.Fatalf("import journal lingered after successful import (err=%v)", err)
	}
}

// validBackupJSON builds a backup that passes strict validation, with
// overrides applied to the config object.
func validBackupJSON(t *testing.T, configOverrides map[string]interface{}, tokens string) string {
	t.Helper()
	hash, err := crypto.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	cfgObj := map[string]interface{}{
		"secret_key":           "48eda9d02f517a33dca485c2809bd6bf6d2b72dc612a3e6d68ad9f0c6a092291",
		"token_encryption_key": "eb0106552b748dd873241cf72f319034e6bece6117616f27dc74a200bdf7fe9b",
		"admin_username":       "admin",
		"admin_password_hash":  hash,
		"session_version":      0,
	}
	for k, v := range configOverrides {
		if v == nil {
			delete(cfgObj, k)
		} else {
			cfgObj[k] = v
		}
	}
	cfgJSON, err := json.Marshal(cfgObj)
	if err != nil {
		t.Fatal(err)
	}
	if tokens == "" {
		tokens = "{}"
	}
	return fmt.Sprintf(`{"version":1,"config":%s,"tokens":%s}`, cfgJSON, tokens)
}

func TestBackupImportRejectsBadShape(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	cases := map[string]string{
		"not json":         "{nope",
		"wrong version":    `{"version":2,"config":{"secret_key":"x"},"tokens":{}}`,
		"no keys":          `{"version":1,"config":{},"tokens":{}}`,
		"unknown top key":  `{"version":1,"config":{},"tokens":{},"evil":1}`,
		"legacy no token":  validBackupJSON(t, map[string]interface{}{"token_encryption_key": nil}, ""),
		"sv above bound":   validBackupJSON(t, map[string]interface{}{"session_version": 2147483648}, ""),
		"short secret":     validBackupJSON(t, map[string]interface{}{"secret_key": "short"}, ""),
		"short token":      validBackupJSON(t, map[string]interface{}{"token_encryption_key": "short"}, ""),
		"bad bcrypt":       validBackupJSON(t, map[string]interface{}{"admin_password_hash": "h"}, ""),
		"bcrypt cost 31":   validBackupJSON(t, map[string]interface{}{"admin_password_hash": "$2a$31$abcdefghijklmnopqrstuuVZp6FqJ0J0J0J0J0J0J0J0J0J0J0J0J"}, ""),
		"no password":      validBackupJSON(t, map[string]interface{}{"admin_password_hash": nil}, ""),
		"type confused id": validBackupJSON(t, map[string]interface{}{"client_id": 42}, ""),
		"type confused sv": validBackupJSON(t, map[string]interface{}{"session_version": "corrupt"}, ""),
		"future totp ctr":  validBackupJSON(t, map[string]interface{}{"totp_last_counter": time.Now().Unix()/30 + 100000}, ""),
		"bad token record": validBackupJSON(t, nil, `{"a@example.com":42}`),
		"empty record":     validBackupJSON(t, nil, `{"a@example.com":{}}`),
		"plaintext refresh": validBackupJSON(t, nil,
			`{"a@example.com":{"refresh_token":"plain","scopes":["https://www.googleapis.com/auth/drive"]}}`),
		"undecryptable": validBackupJSON(t, nil,
			`{"a@example.com":{"refresh_token":"enc:v1:xyz","scopes":["https://www.googleapis.com/auth/drive"]}}`),
		"no drive scope": validBackupJSON(t, nil,
			`{"a@example.com":{"refresh_token":"enc:v1:xyz","scopes":[]}}`),
		"unknown rec field": validBackupJSON(t, nil,
			`{"a@example.com":{"refresh_token":"enc:v1:xyz","scopes":["https://www.googleapis.com/auth/drive"],"evil":1}}`),
	}
	for name, body := range cases {
		rec := httptest.NewRecorder()
		ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d (%s), want 400", name, rec.Code, rec.Body.String())
		}
	}
	// Live config untouched by every rejection.
	if cfg.SecretKey() != "353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a" {
		t.Fatalf("live secret changed by rejected backups: %q", cfg.SecretKey())
	}
}

// Import sets sv = max(current, backup)+1 in both directions, and a
// backup that fails trial load leaves live files untouched.
func TestBackupImportSessionVersionMaxPlusOne(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	// Current sv = 5, backup sv = 2 -> 6 (pre-restore sessions stay dead).
	for i := 0; i < 5; i++ {
		if _, err := cfg.BumpSessionVersion(); err != nil {
			t.Fatal(err)
		}
	}
	body := validBackupJSON(t, map[string]interface{}{"session_version": 2}, "")
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("import: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.SessionVersion() != 6 {
		t.Fatalf("sv after import = %d, want max(5,2)+1=6", cfg.SessionVersion())
	}
	// Backup sv = 20, current = 6 -> 21 (backup-resurrected stay dead).
	body = validBackupJSON(t, map[string]interface{}{"session_version": 20}, "")
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("second import: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.SessionVersion() != 21 {
		t.Fatalf("sv after second import = %d, want max(6,20)+1=21", cfg.SessionVersion())
	}
}

func TestTOTPEnableDisableFlow(t *testing.T) {
	cfg := strongTestConfig(t)

	rec := httptest.NewRecorder()
	TOTPSetup(cfg).ServeHTTP(rec, stepUpReq("POST", "/api/admin/totp/setup", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("setup: got %d (%s)", rec.Code, rec.Body.String())
	}
	var setup struct {
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauth_uri"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &setup); err != nil || setup.Secret == "" {
		t.Fatalf("setup body: %v %s", err, rec.Body.String())
	}
	if !strings.HasPrefix(setup.OTPAuthURI, "otpauth://totp/") {
		t.Fatalf("bad otpauth uri: %s", setup.OTPAuthURI)
	}
	if cfg.TOTPSecret() != "" {
		t.Fatal("setup stored the secret before verification")
	}

	code, err := crypto.TOTPCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Enable without step-up password is refused.
	body := `{"secret":"` + setup.Secret + `","code":"` + code + `"}`
	req := httptest.NewRequest("POST", "/api/admin/totp/enable", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	TOTPEnable(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("enable without step-up: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}
	if cfg.TOTPSecret() != "" {
		t.Fatal("secret stored without step-up")
	}

	svBefore := cfg.SessionVersion()
	rec = httptest.NewRecorder()
	TOTPEnable(cfg).ServeHTTP(rec, stepUpReq("POST", "/api/admin/totp/enable", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("enable: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.TOTPSecret() != setup.Secret {
		t.Fatal("secret not stored after enable")
	}
	if cfg.SessionVersion() != svBefore+1 {
		t.Fatalf("enable did not bump sv: %d -> %d", svBefore, cfg.SessionVersion())
	}
	if rec.Header().Get("Set-Cookie") == "" {
		t.Fatal("enable did not reissue the session cookie")
	}
	raw, err := os.ReadFile(cfg.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), setup.Secret) {
		t.Fatal("TOTP secret stored in plaintext")
	}
	if !strings.Contains(string(raw), "enc:v") {
		t.Fatal("TOTP secret not encrypted at rest")
	}

	// Disable requires BOTH factors: code alone is a step_up_required
	// prompt, not a disable.
	req = httptest.NewRequest("POST", "/api/admin/totp/disable",
		strings.NewReader(`{"step_up_totp":"`+code+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	TOTPDisable(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("disable with code only: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
	}
	// The enrollment code cannot be replayed to disable, even with the
	// password.
	req = httptest.NewRequest("POST", "/api/admin/totp/disable",
		strings.NewReader(`{"step_up_password":"`+testAdminPassword+`","step_up_totp":"`+code+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	TOTPDisable(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disable with replayed enrollment code: got %d, want 403", rec.Code)
	}
	// Disable with the next step's code (inside the drift window, fresh counter).
	code, _ = crypto.TOTPCode(setup.Secret, time.Now().Add(30*time.Second))
	req = httptest.NewRequest("POST", "/api/admin/totp/disable",
		strings.NewReader(`{"step_up_password":"`+testAdminPassword+`","step_up_totp":"`+code+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	TOTPDisable(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.TOTPSecret() != "" {
		t.Fatal("secret still set after disable")
	}
	if cfg.SessionVersion() != svBefore+2 {
		t.Fatalf("disable did not bump sv: got %d, want %d", cfg.SessionVersion(), svBefore+2)
	}
}

func TestTOTPEnableRejectsWeakSecret(t *testing.T) {
	cfg := strongTestConfig(t)
	weak := "GEZDG===" // "123" — 3 bytes
	code, err := crypto.TOTPCode(weak, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	body := `{"secret":"` + weak + `","code":"` + code + `"}`
	rec := httptest.NewRecorder()
	TOTPEnable(cfg).ServeHTTP(rec, stepUpReq("POST", "/api/admin/totp/enable", body))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("weak secret enable: got %d, want 400", rec.Code)
	}
	if cfg.TOTPSecret() != "" {
		t.Fatal("weak secret was stored")
	}
}

// Password change and OAuth credential change via settings require
// step-up; a no-change settings save does not. Every save carries the
// form-load settings_version.
func TestSettingsStepUp(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	settingsBody := func(extra string) string {
		return `{"root_folder_id":"abc","account_storage_cap_gib":"13","admin_username":"admin","settings_version":"` +
			cfg.SettingsVersion() + `"` + extra + `}`
	}
	post := func(body, stepUpPassword string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/admin/settings", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if stepUpPassword != "" {
			req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(stepUpPassword)))
		}
		rec := httptest.NewRecorder()
		UpdateSettings(cfg, pool).ServeHTTP(rec, req)
		return rec
	}

	// No-change save: no step-up needed.
	if rec := post(settingsBody(""), ""); rec.Code != http.StatusOK {
		t.Fatalf("no-change settings save: got %d (%s)", rec.Code, rec.Body.String())
	}
	// Missing settings_version: 409, even for a no-change save.
	noVersion := `{"root_folder_id":"abc","account_storage_cap_gib":"13","admin_username":"admin"}`
	if rec := post(noVersion, ""); rec.Code != http.StatusConflict {
		t.Fatalf("save without settings_version: got %d (%s), want 409", rec.Code, rec.Body.String())
	}

	withPassword := settingsBody(`,"admin_password":"new-password-123"`)
	if rec := post(withPassword, ""); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("password change without step-up: got %d (%s)", rec.Code, rec.Body.String())
	}
	svBefore := cfg.SessionVersion()
	if rec := post(withPassword, testAdminPassword); rec.Code != http.StatusOK {
		t.Fatalf("password change with step-up: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.SessionVersion() != svBefore+1 {
		t.Fatal("password change did not bump sv in the same persist")
	}
	if !crypto.CompareHashPassword(cfg.AdminPasswordHash(), "new-password-123") {
		t.Fatal("password not changed")
	}

	// OAuth credential change through settings also requires step-up
	// (now against the new password).
	withOAuth := settingsBody(`,"client_id":"x.apps.googleusercontent.com","redirect_uri":"https://example.com/cb"`)
	if rec := post(withOAuth, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("oauth change without step-up: got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := post(withOAuth, "new-password-123"); rec.Code != http.StatusOK {
		t.Fatalf("oauth change with step-up: got %d (%s)", rec.Code, rec.Body.String())
	}
}

// Duplicate keys are refused at ANY depth: unknown nested config
// objects/arrays, nested token-record extras and nested
// service-account extras — not only the levels validation
// struct-decodes.
func TestBackupRecursiveDuplicateKeys(t *testing.T) {
	cases := map[string]string{
		"unknown config nested object": `{"version":1,"config":{"extra":{"a":1,"a":2}},"tokens":{}}`,
		"unknown config nested array":  `{"version":1,"config":{"extra":[1,{"a":1,"a":2}]},"tokens":{}}`,
		"unknown config deep":          `{"version":1,"config":{"extra":{"x":{"y":[{"a":1,"\u0061":2}]}}},"tokens":{}}`,
		"token nested extra":           `{"version":1,"config":{},"tokens":{"a@example.com":{"extra":{"a":1,"a":2}}}}`,
		"sa nested extra":              `{"version":1,"config":{},"tokens":{},"service_accounts":{"sa.json":{"extra":{"a":1,"a":2}}}}`,
		"nested invalid utf8 key":      "{\"version\":1,\"config\":{\"extra\":{\"a\xff\":1,\"a\xfe\":2}},\"tokens\":{}}",
		"warnings nested":              `{"version":1,"config":{},"tokens":{},"warnings":[{"a":1,"a":2}]}`,
	}
	for name, body := range cases {
		if err := checkBackupRawKeys([]byte(body)); err == nil {
			t.Errorf("%s: checkBackupRawKeys = nil, want refusal", name)
		}
	}
	// Genuinely unknown nested keys without duplicates stay allowed.
	ok := `{"version":1,"config":{"extra":{"a":{"b":[1,{"c":2}]},"A":3}},"tokens":{}}`
	if err := checkBackupRawKeys([]byte(ok)); err != nil {
		t.Errorf("valid nested unknown keys refused: %v", err)
	}
	// Import-level: a valid backup carrying a nested duplicate in
	// an unknown config value is a 400 and changes nothing.
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	body := validBackupJSON(t, nil, "")
	body = strings.Replace(body,
		`"token_encryption_key":"eb0106552b748dd873241cf72f319034e6bece6117616f27dc74a200bdf7fe9b"}`,
		`"token_encryption_key":"eb0106552b748dd873241cf72f319034e6bece6117616f27dc74a200bdf7fe9b","extra":{"x":[1,{"a":1,"a":2}]}}`, 1)
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("nested-duplicate import: got %d (%s), want 400", rec.Code, rec.Body.String())
	}
	if cfg.SecretKey() != "353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a" {
		t.Fatal("live config changed by refused nested-duplicate import")
	}
}

// Trailing ]/} garbage after the backup object is invalid JSON
// (dec.More() used to miss it).
func TestBackupImportTrailingGarbage(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	valid := validBackupJSON(t, nil, "")
	for _, suffix := range []string{" ]", " }", " garbage"} {
		rec := httptest.NewRecorder()
		ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", valid+suffix))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("trailing %q: got %d (%s), want 400", suffix, rec.Code, rec.Body.String())
		}
	}
	if cfg.SecretKey() != "353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a" {
		t.Fatal("live config changed by trailing-garbage imports")
	}
}

// Passphrase envelope round-trip: export with
// X-Backup-Passphrase-B64, wrong/missing passphrase is a clean 400
// with no state change, correct passphrase imports. Plaintext
// export/import compatibility is covered by the round-trip test.
func TestBackupPassphraseEnvelopeRoundTrip(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	const passphrase = "correct backup passphrase"
	req := stepUpReq("GET", "/api/admin/backup", "")
	req.Header.Set(backupPassphraseHeader, base64.StdEncoding.EncodeToString([]byte(passphrase)))
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("encrypted export: got %d (%s)", rec.Code, rec.Body.String())
	}
	envelope := rec.Body.String()
	if !strings.Contains(envelope, backupEnvelopeFormat) {
		t.Fatalf("export is not an envelope: %s", envelope)
	}
	if strings.Contains(envelope, "test-secret-key") || strings.Contains(envelope, "secret_key") {
		t.Fatal("envelope leaks plaintext config")
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, ".encrypted.json") {
		t.Fatalf("encrypted filename missing: %q", cd)
	}
	// Too-short passphrase refused at export.
	req = stepUpReq("GET", "/api/admin/backup", "")
	req.Header.Set(backupPassphraseHeader, base64.StdEncoding.EncodeToString([]byte("short")))
	rec = httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "backup_passphrase_too_short") {
		t.Fatalf("short passphrase export: got %d (%s), want 400 backup_passphrase_too_short", rec.Code, rec.Body.String())
	}
	// Missing passphrase: clean 400, nothing changed.
	svBefore := cfg.SessionVersion()
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", envelope))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "backup_passphrase_required") {
		t.Fatalf("import without passphrase: got %d (%s), want 400 backup_passphrase_required", rec.Code, rec.Body.String())
	}
	// Wrong passphrase: clean 400, nothing changed.
	req = stepUpReq("POST", "/api/admin/backup", envelope)
	req.Header.Set(backupPassphraseHeader, base64.StdEncoding.EncodeToString([]byte("wrong backup passphrase")))
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "backup_decryption_failed") {
		t.Fatalf("import wrong passphrase: got %d (%s), want 400 backup_decryption_failed", rec.Code, rec.Body.String())
	}
	if cfg.SessionVersion() != svBefore || cfg.SecretKey() != "353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a" {
		t.Fatal("state changed by failed encrypted imports")
	}
	// Correct passphrase imports (step-up via headers).
	req = stepUpReq("POST", "/api/admin/backup", envelope)
	req.Header.Set(backupPassphraseHeader, base64.StdEncoding.EncodeToString([]byte(passphrase)))
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("encrypted import: got %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg.SessionVersion() != svBefore+1 {
		t.Fatalf("sv after encrypted import = %d, want %d", cfg.SessionVersion(), svBefore+1)
	}
}

// An env-only token key: plaintext export refused (as before),
// encrypted export allowed and self-contained (key inside the
// envelope, restorable).
func TestBackupEnvTokenKeyEncryptedExport(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	const envKey = "env-token-key-0123456789abcdef0123"
	t.Setenv("TOKEN_ENCRYPTION_KEY", envKey)
	hash, err := crypto.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oauth_config.json")
	content := fmt.Sprintf(`{"secret_key":"353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a","root_folder_id":"abc","admin_username":"admin","admin_password_hash":%q}`, hash)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.TokenKeyFromEnv() {
		t.Fatal("token key should be env-sourced")
	}
	// Plaintext: refused.
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "env_secret_not_exportable") {
		t.Fatalf("plaintext env-key export: got %d (%s), want 409 env_secret_not_exportable", rec.Code, rec.Body.String())
	}
	// Encrypted: allowed, and the decrypted backup carries the
	// env key and passes the import validator.
	const passphrase = "env key backup passphrase"
	req := stepUpReq("GET", "/api/admin/backup", "")
	req.Header.Set(backupPassphraseHeader, base64.StdEncoding.EncodeToString([]byte(passphrase)))
	rec = httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("encrypted env-key export: got %d (%s)", rec.Code, rec.Body.String())
	}
	plaintext, err := decryptBackupEnvelope(rec.Body.Bytes(), passphrase)
	if err != nil {
		t.Fatal(err)
	}
	var backup backupFile
	if err := json.Unmarshal(plaintext, &backup); err != nil {
		t.Fatal(err)
	}
	if key, _ := backupConfigString(backup.Config, "token_encryption_key"); key != envKey {
		t.Fatalf("decrypted backup token key = %q, want env key included", key)
	}
	if _, err := validateBackup(&backup); err != nil {
		t.Fatalf("decrypted env-key backup fails validator: %v", err)
	}
	for _, warning := range backup.Warnings {
		if strings.Contains(warning, "not captured") && strings.Contains(warning, "token_encryption_key") {
			t.Fatalf("warning claims env key not captured: %q", warning)
		}
	}
}
