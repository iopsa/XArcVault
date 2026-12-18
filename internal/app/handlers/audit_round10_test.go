package handlers

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xarcvault/internal/app/drive"
)

// round10ServiceAccountJSON builds a service-account credential
// with a real RSA key, so pool.Load actually pools it (the fake
// "x" keys in older fixtures only exercise file staging).
func round10ServiceAccountJSON(t *testing.T, email string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	raw, err := json.Marshal(map[string]string{
		"type":         "service_account",
		"private_key":  string(pemBytes),
		"client_email": email,
		"token_uri":    "https://oauth2.googleapis.com/token",
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Round 10 #1: a DeleteAccount that stages a service account aside
// and then fails (here: an unreadable .json candidate aborts the
// scan after staging) restores the file AND reloads the pool. A
// pool Load that ran during the staged window swapped in a
// snapshot without the account; without the reload the restored
// account stays lost from the pool until an unrelated reload.
// The pool starts empty here, standing in for that staged-window
// snapshot: after the failed delete the account must be pooled.
func TestDeleteAccountFailedRestoreReloadsPool(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	saPath := filepath.Join(cfg.CredentialsDir(), "aaa-sa.json")
	sa := round10ServiceAccountJSON(t, "a@example.com")
	if err := os.WriteFile(saPath, []byte(sa), 0o600); err != nil {
		t.Fatal(err)
	}
	// Unreadable candidate sorting after the SA (symlink to a
	// directory, as in round 5): staging succeeds, then the scan
	// fails closed and the SA is restored.
	targetDir := filepath.Join(cfg.CredentialsDir(), "target-dir")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetDir, filepath.Join(cfg.CredentialsDir(), "zzz.json")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json"),
		[]byte(`{"a@example.com":{"refresh_token":"r","scopes":["https://www.googleapis.com/auth/drive"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	req := stepUpReq("DELETE", "/api/storage/accounts/a@example.com", "")
	req.SetPathValue("email", "a@example.com")
	rec := httptest.NewRecorder()
	DeleteAccount(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("failed delete: got %d (%s), want 500", rec.Code, rec.Body.String())
	}
	if data, err := os.ReadFile(saPath); err != nil || string(data) != sa {
		t.Fatalf("staged service account not restored: %v", err)
	}
	found := false
	for _, email := range pool.Emails() {
		if email == "a@example.com" {
			found = true
		}
	}
	if !found {
		t.Fatalf("restored service account not back in pool after failed delete; pool=%v", pool.Emails())
	}
}

// Round 10 #2 (upload half): with MAX_UPLOAD_BYTES at math.MaxInt64
// the declared-size check must not overflow into rejecting every
// declared upload. The empty pool still refuses the upload, but
// for storage, not for exceeding the (effectively unlimited) limit.
func TestUploadHugeMaxUploadBytesDeclaredNotRejected(t *testing.T) {
	t.Setenv("MAX_UPLOAD_BYTES", fmt.Sprint(int64(math.MaxInt64)))
	cfg := strongTestConfig(t)
	if cfg.MaxUploadBytes() <= 0 {
		t.Fatalf("MaxUploadBytes = %d, want clamped positive", cfg.MaxUploadBytes())
	}
	pool := drive.NewPool(cfg)
	req := httptest.NewRequest("POST", "/api/upload", strings.NewReader("x"))
	req.ContentLength = 1 << 20
	rec := httptest.NewRecorder()
	Upload(cfg, pool).ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "File exceeds") {
		t.Fatalf("declared upload rejected as over-limit with huge MAX_UPLOAD_BYTES: %d %s", rec.Code, rec.Body.String())
	}
}

// Round 10 #2 (arithmetic half): reservation rounding and the
// staging sink stay sane at the top of the int64 range.
func TestUploadArithmeticSaturates(t *testing.T) {
	if got := roundedReservationNeed(math.MaxInt64-1, math.MaxInt64, false); got < math.MaxInt64-1 {
		t.Fatalf("roundedReservationNeed near MaxInt64 = %d, want >= staged", got)
	}
	var buf strings.Builder
	written, err := copyStaging(&buf, strings.NewReader("hello"), math.MaxInt64, nil, nil)
	if err != nil || written != 5 || buf.String() != "hello" {
		t.Fatalf("copyStaging with MaxInt64 limit: written=%d err=%v buf=%q", written, err, buf.String())
	}
}

// Round 10 #3: export warnings aggregate skipped non-SA files into
// one counted, capped warning, so an export with far more than 32
// skipped files (or one very long filename) never produces a
// backup its own validator rejects.
func TestExportWarningsAggregateAndCap(t *testing.T) {
	var skipped []string
	for i := 0; i < 100; i++ {
		skipped = append(skipped, fmt.Sprintf("notes-%03d.json", i))
	}
	skipped = append(skipped, strings.Repeat("x", 600)+".json")
	warnings := exportWarnings(skipped, []string{"backend_url"})
	if len(warnings) != 2 {
		t.Fatalf("warnings = %d (%q), want 2 aggregated", len(warnings), warnings)
	}
	for _, w := range warnings {
		if len(w) > maxBackupWarningBytes {
			t.Fatalf("warning %d bytes, over validator bound %d: %q", len(w), maxBackupWarningBytes, w)
		}
	}
	if !strings.HasPrefix(warnings[0], "101 credentials file(s)") {
		t.Fatalf("aggregate warning does not carry the exact count: %q", warnings[0])
	}
	if !strings.Contains(warnings[0], "more") && !strings.Contains(warnings[0], "…") {
		t.Fatalf("aggregate warning does not say names were elided: %q", warnings[0])
	}
	// A single very long skipped name: still one capped warning
	// with the count intact.
	warnings = exportWarnings([]string{strings.Repeat("y", 600) + ".json"}, nil)
	if len(warnings) != 1 || len(warnings[0]) > maxBackupWarningBytes ||
		!strings.HasPrefix(warnings[0], "1 credentials file(s)") {
		t.Fatalf("long-name warnings = %q", warnings)
	}
	if got := exportWarnings(nil, nil); len(got) != 0 {
		t.Fatalf("no skipped/env-locked: warnings = %q, want none", got)
	}
}

// Round 10 #3 (end to end): exporting with 40 non-service-account
// .json files in credentials/ succeeds (200) with an aggregated
// warning instead of self-rejecting as unrestorable.
func TestExportBackupManySkippedFiles(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		name := filepath.Join(cfg.CredentialsDir(), fmt.Sprintf("notes-%02d.json", i))
		if err := os.WriteFile(name, []byte(`{"hello":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("export with 40 skipped files: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var backup backupFile
	if err := json.Unmarshal(rec.Body.Bytes(), &backup); err != nil {
		t.Fatal(err)
	}
	if len(backup.Warnings) != 1 || !strings.HasPrefix(backup.Warnings[0], "40 credentials file(s)") {
		t.Fatalf("export warnings = %q, want one aggregated 40-file warning", backup.Warnings)
	}
	if _, err := validateBackup(&backup); err != nil {
		t.Fatalf("exported backup fails its own validator: %v", err)
	}
}
