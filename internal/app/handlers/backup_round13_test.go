package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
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

// Round 13 M4: a predictable journal-validation failure
// (folded-duplicate service accounts in the CURRENT state)
// refuses the import 409 naming the files, before the step-up
// TOTP code is consumed — the same code then imports fine once
// the operator fixes the directory.
func TestImportJournalValidationBeforeTOTPConsume(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	secret := enableTOTPForTest(t, cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"SA.json", "sa.json"} {
		writeCredentialsFile(t, cfg.CredentialsDir(), name,
			testServiceAccountJSONFor("a@example.com"))
	}
	_, counterBefore := cfg.TOTPState()
	body := strings.TrimSuffix(validBackupJSON(t, nil, ""), "}") +
		`,"service_accounts":{}}`
	code, err := crypto.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req := stepUpReq("POST", "/api/admin/backup", body)
	req.Header.Set("X-Step-Up-Totp", code)
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "import_journal_invalid") ||
		!strings.Contains(rec.Body.String(), "SA.json") ||
		!strings.Contains(rec.Body.String(), "sa.json") {
		t.Fatalf("folded-duplicate import: got %d (%s), want 409 naming both files",
			rec.Code, rec.Body.String())
	}
	if _, counter := cfg.TOTPState(); counter != counterBefore {
		t.Fatalf("TOTP counter consumed by predictable refusal: %d -> %d",
			counterBefore, counter)
	}
	// Fix the directory; the SAME code must still work.
	if err := os.Remove(filepath.Join(cfg.CredentialsDir(), "SA.json")); err != nil {
		t.Fatal(err)
	}
	req = stepUpReq("POST", "/api/admin/backup", body)
	req.Header.Set("X-Step-Up-Totp", code)
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("import after fix with same code: got %d (%s)", rec.Code, rec.Body.String())
	}
}

// An empty current token store is the same predictable refusal:
// 409 naming oauth_tokens.json, TOTP code unburned.
func TestImportEmptyTokenStoreBeforeTOTPConsume(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	secret := enableTOTPForTest(t, cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	if err := os.WriteFile(tokensPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, counterBefore := cfg.TOTPState()
	code, err := crypto.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req := stepUpReq("POST", "/api/admin/backup", validBackupJSON(t, nil, ""))
	req.Header.Set("X-Step-Up-Totp", code)
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "import_journal_invalid") ||
		!strings.Contains(rec.Body.String(), "oauth_tokens.json") {
		t.Fatalf("empty token store import: got %d (%s), want 409 naming oauth_tokens.json",
			rec.Code, rec.Body.String())
	}
	if _, counter := cfg.TOTPState(); counter != counterBefore {
		t.Fatalf("TOTP counter consumed: %d -> %d", counterBefore, counter)
	}
	if err := os.Remove(tokensPath); err != nil {
		t.Fatal(err)
	}
	req = stepUpReq("POST", "/api/admin/backup", validBackupJSON(t, nil, ""))
	req.Header.Set("X-Step-Up-Totp", code)
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("import after removing empty store, same code: got %d (%s)",
			rec.Code, rec.Body.String())
	}
}

// Round 13 M5: aggregate stat caps refuse an oversized
// candidate set before reading it.
func TestReadServiceAccountsAggregateCaps(t *testing.T) {
	// Count cap.
	dir := t.TempDir()
	for i := 0; i <= maxServiceAccountCandidates; i++ {
		name := filepath.Join(dir, fmt.Sprintf("sa-%04d.json", i))
		if err := os.WriteFile(name, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := readServiceAccounts(dir); !errors.Is(err, errServiceAccountAggregateTooLarge) {
		t.Fatalf("count cap: err = %v", err)
	}

	// Total-bytes cap, judged by stat (sparse files: the cap
	// must trip without reading 33 MiB).
	dir = t.TempDir()
	for i := 0; i < 33; i++ {
		name := filepath.Join(dir, fmt.Sprintf("big-%02d.json", i))
		f, err := os.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(1 << 20); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	if _, _, err := readServiceAccounts(dir); !errors.Is(err, errServiceAccountAggregateTooLarge) ||
		!strings.Contains(err.Error(), "big-") {
		t.Fatalf("bytes cap: err = %v", err)
	}

	// Collision probe aggregate cap.
	dir = t.TempDir()
	for i := 0; i < 17; i++ {
		// Folded duplicates of one incoming name via case
		// variants of a long stem.
		stem := []byte("aaaaaaaaaaaaaaaaaaaa")
		for bit := 0; bit < 5; bit++ {
			if i>>bit&1 == 1 {
				stem[bit] = 'A'
			}
		}
		name := filepath.Join(dir, string(stem)+".json")
		f, err := os.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(1 << 20); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	incoming := map[string][]byte{
		"aaaaaaaaaaaaaaaaaaaa.json": []byte(`{}`),
	}
	if _, err := serviceAccountCollision(dir, incoming); !errors.Is(err, errServiceAccountAggregateTooLarge) {
		t.Fatalf("collision bytes cap: err = %v", err)
	}
}

// Backup session extraction matches RequireAuth candidates:
// lowercase/tab Bearer spellings work, and an invalid Bearer
// does not shadow a valid cookie.
func TestBackupSessionCandidatesMatchMiddleware(t *testing.T) {
	cfg := strongTestConfig(t)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*http.Request){
		"lowercase bearer": func(r *http.Request) {
			r.Header.Set("Authorization", "bearer "+token)
		},
		"tab bearer": func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer\t"+token)
		},
		"invalid bearer + valid cookie": func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer not-a-token")
			r.AddCookie(&http.Cookie{Name: middleware.SecureSessionCookieName, Value: token})
		},
		"empty bearer + valid cookie": func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer ")
			r.AddCookie(&http.Cookie{Name: middleware.SecureSessionCookieName, Value: token})
		},
	}
	for name, setup := range cases {
		req := httptest.NewRequest("GET", "/api/admin/backup", nil)
		setup(req)
		if _, ok := backupAdminSessionClaims(cfg, req); !ok {
			t.Errorf("%s: backup session claims refused a session RequireAuth accepts", name)
		}
	}
}

// BenchmarkMarshalAndValidateExportBackup measures the export
// validation sequence inside the locks (marshal + raw-key scan
// + validate + round-trip identity) on a mid-size backup.
func BenchmarkMarshalAndValidateExportBackup(b *testing.B) {
	aead, err := crypto.NewSecretAEAD("eb0106552b748dd873241cf72f319034e6bece6117616f27dc74a200bdf7fe9b")
	if err != nil {
		b.Fatal(err)
	}
	enc, err := crypto.EncryptSecret(aead, "refresh-token-value")
	if err != nil {
		b.Fatal(err)
	}
	tokens := map[string]json.RawMessage{}
	for i := 0; i < 200; i++ {
		tokens[fmt.Sprintf("user%03d@example.com", i)] = json.RawMessage(
			`{"refresh_token":"` + enc + `","scopes":["https://www.googleapis.com/auth/drive"]}`)
	}
	sas := map[string]json.RawMessage{}
	for i := 0; i < 20; i++ {
		sas[fmt.Sprintf("sa-%02d.json", i)] = json.RawMessage(
			testServiceAccountJSONFor(fmt.Sprintf("sa%02d@example.com", i)))
	}
	// validBackupJSON needs a *testing.T for its hash helper;
	// build the config object directly instead.
	hash, err := crypto.HashPassword(testAdminPassword)
	if err != nil {
		b.Fatal(err)
	}
	cfgObj := map[string]interface{}{
		"secret_key":           "48eda9d02f517a33dca485c2809bd6bf6d2b72dc612a3e6d68ad9f0c6a092291",
		"token_encryption_key": "eb0106552b748dd873241cf72f319034e6bece6117616f27dc74a200bdf7fe9b",
		"admin_username":       "admin",
		"admin_password_hash":  hash,
		"session_version":      0,
	}
	configRaw := map[string]json.RawMessage{}
	for k, v := range cfgObj {
		raw, _ := json.Marshal(v)
		configRaw[k] = raw
	}
	backup := &backupFile{
		Version:         1,
		ExportedAt:      "2026-12-19T00:00:00Z",
		Warning:         backupWarning,
		Config:          configRaw,
		Tokens:          tokens,
		ServiceAccounts: sas,
	}
	if _, err := marshalAndValidateExportBackup(backup); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := marshalAndValidateExportBackup(backup); err != nil {
			b.Fatal(err)
		}
	}
}
