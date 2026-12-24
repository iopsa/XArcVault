package handlers

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"drivestash/internal/app/drive"
)

// New admin passwords must be at least 12 characters, on the
// regular settings path and the forced default-password change
// (same handler). Existing shorter passwords keep working at
// login: the minimum gates setting, never signing in.
func TestSettingsNewPasswordMinimum12(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	for _, short := range []string{"eight123", "eleven12345"} {
		body := settingsPayload(cfg, map[string]string{"admin_password": short})
		rec := postSettings(cfg, pool, body, testAdminPassword, "")
		if rec.Code != http.StatusBadRequest ||
			!strings.Contains(rec.Body.String(), "at least 12 characters") {
			t.Fatalf("new password %d chars: got %d (%s), want 400 at-least-12",
				len(short), rec.Code, rec.Body.String())
		}
	}
	// Exactly 12 is accepted and signs in.
	body := settingsPayload(cfg, map[string]string{"admin_password": "twelve123456"})
	if rec := postSettings(cfg, pool, body, testAdminPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("12-char new password: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if rec := loginAs(cfg, "twelve123456", ""); rec.Code != http.StatusOK {
		t.Fatalf("login with 12-char password: got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestForcedChangePasswordMinimum12(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := round31ConfigWithPassword(t, testAdminPassword)
	pool := drive.NewPool(cfg)
	if err := cfg.MarkMustChangePassword(); err != nil {
		t.Fatal(err)
	}
	body := settingsPayload(cfg, map[string]string{"admin_password": "eleven12345"})
	rec := postSettings(cfg, pool, body, testAdminPassword, "")
	if rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "at least 12 characters") {
		t.Fatalf("forced change to 11 chars: got %d (%s), want 400 at-least-12",
			rec.Code, rec.Body.String())
	}
	if !cfg.MustChangePassword() {
		t.Fatal("must-change cleared by a rejected short password")
	}
	body = settingsPayload(cfg, map[string]string{"admin_password": "twelve123456"})
	if rec := postSettings(cfg, pool, body, testAdminPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("forced change to 12 chars: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if cfg.MustChangePassword() {
		t.Fatal("must-change still set after accepted forced change")
	}
}

// A pre-existing password shorter than 12 still signs in; only
// setting a new one is gated.
func TestExistingShortPasswordStillLogsIn(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := round31ConfigWithPassword(t, "short8pw")
	if rec := loginAs(cfg, "short8pw", ""); rec.Code != http.StatusOK {
		t.Fatalf("login with existing 8-char password: got %d (%s), want 200",
			rec.Code, rec.Body.String())
	}
}

// Plaintext backup export needs the explicit contains-secrets
// confirmation header on top of step-up; an absent passphrase
// alone no longer produces the secret-bearing file. Encrypted
// export needs no such header.
func TestBackupPlaintextExportRequiresExplicitConfirmation(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)

	export := func(mutate func(*http.Request)) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/api/admin/backup", nil)
		req.Header.Set("X-Step-Up-Password-B64",
			base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
		if mutate != nil {
			mutate(req)
		}
		rec := httptest.NewRecorder()
		ExportBackup(cfg).ServeHTTP(rec, req)
		return rec
	}

	// Step-up proof but no confirmation: refused, nothing exported.
	rec := export(nil)
	if rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "backup_plaintext_confirmation_required") {
		t.Fatalf("plaintext export without confirmation: got %d (%s), want 400 backup_plaintext_confirmation_required",
			rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Disposition") != "" {
		t.Fatal("refused plaintext export still sent a download")
	}
	// A wrong confirmation value is not a confirmation.
	rec = export(func(req *http.Request) {
		req.Header.Set(backupPlaintextConfirmHeader, "yes")
	})
	if rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "backup_plaintext_confirmation_required") {
		t.Fatalf("plaintext export with wrong confirmation: got %d (%s), want 400",
			rec.Code, rec.Body.String())
	}
	// The explicit confirmation exports plaintext as before.
	rec = export(func(req *http.Request) {
		req.Header.Set(backupPlaintextConfirmHeader, backupPlaintextConfirmValue)
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("confirmed plaintext export: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	// Encrypted export needs no plaintext confirmation.
	rec = export(func(req *http.Request) {
		req.Header.Set(backupPassphraseHeader,
			base64.StdEncoding.EncodeToString([]byte("correct backup passphrase")))
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), backupEnvelopeFormat) {
		t.Fatalf("encrypted export without plaintext confirmation: got %d (%s), want 200 envelope",
			rec.Code, rec.Body.String())
	}
	// No step-up at all still gets the step-up refusal first, so
	// the confirmation gate is not an unauthenticated oracle.
	rec = httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/backup", nil))
	if rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("export without step-up: got %d (%s), want 403 step_up_required",
			rec.Code, rec.Body.String())
	}
}
