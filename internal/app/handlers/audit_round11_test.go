package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// round11ServiceAccountJSON is a service-account credential that
// passes backup validation (usable-looking private key, valid
// email) without needing a real RSA key.
func round11ServiceAccountJSON(email string) string {
	return `{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----\n","client_email":"` + email + `"}`
}

// writeCredentialsFile writes a credentials-dir file, skipping the
// test on filesystems that cannot represent the name at all
// (non-UTF-8 names are a Linux-filesystem phenomenon; APFS/NTFS
// reject them at creation, so there is nothing to export there).
func writeCredentialsFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Skipf("filesystem cannot represent filename %q: %v", name, err)
	}
}

// Round 11 #1: service-account filenames that are not valid UTF-8
// cannot be represented in the JSON backup — encoding rewrites the
// invalid bytes to U+FFFD, so two accounts whose names differ only
// in those bytes would collapse into one map key and one account
// would be silently dropped at restore. Export must refuse with a
// clear, actionable error instead.
func TestExportBackupRejectsNonUTF8ServiceAccountFilenames(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	writeCredentialsFile(t, cfg.CredentialsDir(), "sa-\xff.json", round11ServiceAccountJSON("a@example.com"))
	writeCredentialsFile(t, cfg.CredentialsDir(), "sa-\xfe.json", round11ServiceAccountJSON("b@example.com"))

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict {
		t.Fatalf("export with non-UTF-8 SA filenames: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "invalid_credentials_filename") ||
		!strings.Contains(body, "not valid UTF-8") ||
		!strings.Contains(body, "rename") {
		t.Fatalf("export refusal is not clear/actionable: %s", body)
	}
	// The offending name is identified with its invalid byte
	// escaped, so the operator can find the exact file.
	if !strings.Contains(body, `\xff`) && !strings.Contains(body, `\xfe`) {
		t.Fatalf("export refusal does not identify the offending filename: %s", body)
	}
}

// Round 11 #1 (skipped half): a non-service-account credentials
// file with a non-UTF-8 name would be named in the export warning
// only after U+FFFD rewriting — a file that does not exist. Export
// refuses with a rename/remove instruction instead.
func TestExportBackupRejectsNonUTF8SkippedFilename(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	writeCredentialsFile(t, cfg.CredentialsDir(), "notes-\xff.json", `{"hello":1}`)

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict {
		t.Fatalf("export with non-UTF-8 skipped filename: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "invalid_credentials_filename") ||
		!strings.Contains(body, "not valid UTF-8") ||
		!strings.Contains(body, `\xff`) ||
		!strings.Contains(body, "rename or remove") {
		t.Fatalf("export refusal is not clear/actionable: %s", body)
	}
}

// Round 11 #1 (no over-rejection): a valid non-ASCII UTF-8
// service-account filename exports fine and survives the round
// trip byte-for-byte.
func TestExportBackupUTF8ServiceAccountFilenamePreserved(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	name := "café-sa.json"
	writeCredentialsFile(t, cfg.CredentialsDir(), name, round11ServiceAccountJSON("a@example.com"))

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("export with UTF-8 SA filename: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var backup backupFile
	if err := json.Unmarshal(rec.Body.Bytes(), &backup); err != nil {
		t.Fatal(err)
	}
	if _, ok := backup.ServiceAccounts[name]; !ok || len(backup.ServiceAccounts) != 1 {
		t.Fatalf("exported service accounts = %v, want exactly %q", backup.ServiceAccounts, name)
	}
	if _, err := validateBackup(&backup); err != nil {
		t.Fatalf("exported backup fails its own validator: %v", err)
	}
}

// Round 11 #1 (round-trip backstop): even bypassing the filename
// pre-check, validating the marshaled bytes must catch the
// U+FFFD key collapse — the surviving single account validates
// fine on its own, so only the key-identity comparison sees the
// silent drop. A single renamed key and a mangled warning are
// caught the same way.
func TestExportRoundTripDetectsEncodingLoss(t *testing.T) {
	build := func(t *testing.T, mutate func(*backupFile)) *backupFile {
		t.Helper()
		var backup backupFile
		if err := json.Unmarshal([]byte(validBackupJSON(t, nil, "")), &backup); err != nil {
			t.Fatal(err)
		}
		mutate(&backup)
		return &backup
	}
	cases := map[string]func(*backupFile){
		"two SA keys collapse into one": func(b *backupFile) {
			b.ServiceAccounts = map[string]json.RawMessage{
				"sa-\xff.json": json.RawMessage(round11ServiceAccountJSON("a@example.com")),
				"sa-\xfe.json": json.RawMessage(round11ServiceAccountJSON("b@example.com")),
			}
		},
		"one SA key renamed by encoding": func(b *backupFile) {
			b.ServiceAccounts = map[string]json.RawMessage{
				"sa-\xff.json": json.RawMessage(round11ServiceAccountJSON("a@example.com")),
			}
		},
		"warning filename mangled": func(b *backupFile) {
			b.Warnings = []string{"1 credentials file(s) are not service accounts and are not included in the backup: notes-\xff.json"}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			backup := build(t, mutate)
			data, err := json.MarshalIndent(backup, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if err := validateExportRoundTrip(backup, data); err == nil {
				t.Fatalf("round trip accepted encoding loss; marshaled=%s", data)
			}
		})
	}

	// The unmutated backup round-trips cleanly.
	backup := build(t, func(b *backupFile) {
		b.ServiceAccounts = map[string]json.RawMessage{
			"sa.json": json.RawMessage(round11ServiceAccountJSON("a@example.com")),
		}
		b.Warnings = []string{"1 credentials file(s) are not service accounts and are not included in the backup: notes.json"}
	})
	data, err := json.MarshalIndent(backup, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateExportRoundTrip(backup, data); err != nil {
		t.Fatalf("round trip rejected a lossless backup: %v", err)
	}
}

// Round 11 #1 (validator half): the import validator itself
// rejects non-UTF-8 service-account filenames and warnings, so no
// path can assemble a backup the encoder would rewrite.
func TestValidateBackupRejectsNonUTF8NamesAndWarnings(t *testing.T) {
	if err := validateServiceAccounts(map[string]json.RawMessage{
		"sa-\xff.json": json.RawMessage(round11ServiceAccountJSON("a@example.com")),
	}); err == nil {
		t.Fatal("validateServiceAccounts accepted a non-UTF-8 filename")
	}
	if err := validateExportCredentialFilenames(
		map[string][]byte{"café.json": []byte("{}")},
		[]string{"notes.json"},
	); err != nil {
		t.Fatalf("validateExportCredentialFilenames rejected valid UTF-8 names: %v", err)
	}
}
