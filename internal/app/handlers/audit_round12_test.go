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

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
)

// Round 12 #1: service-account filenames that differ only in
// Unicode normalization (NFC vs NFD) are distinct files on Linux
// but the same file on a normalization-insensitive filesystem
// (default APFS), so every folded decision — import validation,
// non-SA collision detection, install keep-set, export — must
// fold normalization as well as case. A backup carrying both
// spellings would restore one account over the other.
const (
	round12NFCName = "caf\u00e9.json"  // café, composed
	round12NFDName = "cafe\u0301.json" // café, decomposed
)

func TestValidateServiceAccountsRejectsNormalizationVariants(t *testing.T) {
	if round12NFCName == round12NFDName {
		t.Fatal("NFC and NFD test names must differ byte-for-byte")
	}
	if foldServiceAccountFilename(round12NFCName) != foldServiceAccountFilename(round12NFDName) {
		t.Fatal("NFC and NFD names do not fold to the same comparison form")
	}
	sa := func(email string) json.RawMessage {
		return json.RawMessage(round11ServiceAccountJSON(email))
	}
	if err := validateServiceAccounts(map[string]json.RawMessage{
		round12NFCName: sa("a@example.com"),
		round12NFDName: sa("b@example.com"),
	}); err == nil {
		t.Fatal("validateServiceAccounts accepted NFC/NFD variant pair")
	} else if !strings.Contains(err.Error(), "normalization") {
		t.Fatalf("rejection does not explain the normalization collision: %v", err)
	}
	// Case and normalization combined is the same collision.
	if err := validateServiceAccounts(map[string]json.RawMessage{
		"CAF\u00c9.json": sa("a@example.com"),
		round12NFDName:   sa("b@example.com"),
	}); err == nil {
		t.Fatal("validateServiceAccounts accepted case+normalization variant pair")
	}
	// No over-rejection: either spelling alone is a valid name.
	for _, name := range []string{round12NFCName, round12NFDName} {
		if err := validateServiceAccounts(map[string]json.RawMessage{
			name: sa("a@example.com"),
		}); err != nil {
			t.Fatalf("validateServiceAccounts rejected single %q: %v", name, err)
		}
	}
}

func TestServiceAccountNormalizationCollisionAndKeepSet(t *testing.T) {
	// A non-service-account file under the NFD spelling collides
	// with an incoming NFC service account: installing would
	// destroy it on a normalization-insensitive filesystem.
	dir := t.TempDir()
	writeCredentialsFile(t, dir, round12NFDName, `{"hello":1}`)
	name, err := serviceAccountCollision(dir, map[string][]byte{
		round12NFCName: []byte(round11ServiceAccountJSON("a@example.com")),
	})
	if err != nil || name != round12NFCName {
		t.Fatalf("serviceAccountCollision(NFD non-SA vs NFC SA) = %q, %v; want %q", name, err, round12NFCName)
	}
	if err := installServiceAccounts(dir, map[string][]byte{
		round12NFCName: []byte(round11ServiceAccountJSON("a@example.com")),
	}); err == nil {
		t.Fatal("installServiceAccounts overwrote normalization-variant non-SA file")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("credentials dir after refused install: %v entries, err %v", len(entries), err)
	}
	data, err := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if err != nil || !strings.Contains(string(data), "hello") {
		t.Fatalf("non-SA file modified by refused install: %q, %v", data, err)
	}

	// Keep-set: an existing NFD service account kept under its NFC
	// spelling is replaced, leaving exactly one file with the new
	// contents — never both spellings, never the installed file
	// deleted after the write.
	dir = t.TempDir()
	writeCredentialsFile(t, dir, round12NFDName, round11ServiceAccountJSON("a@example.com"))
	if name, err := serviceAccountCollision(dir, map[string][]byte{
		round12NFCName: []byte(round11ServiceAccountJSON("b@example.com")),
	}); err != nil || name != "" {
		t.Fatalf("serviceAccountCollision(NFD SA vs NFC SA) = %q, %v; want no collision", name, err)
	}
	if err := installServiceAccounts(dir, map[string][]byte{
		round12NFCName: []byte(round11ServiceAccountJSON("b@example.com")),
	}); err != nil {
		t.Fatal(err)
	}
	entries, err = os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("credentials dir after variant install: %v entries, err %v; want exactly 1", len(entries), err)
	}
	data, err = os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if err != nil || !strings.Contains(string(data), "b@example.com") {
		t.Fatalf("installed account = %q, %v; want the incoming b@example.com account", data, err)
	}
	if foldServiceAccountFilename(entries[0].Name()) != foldServiceAccountFilename(round12NFCName) {
		t.Fatalf("installed filename %q is not the café.json slot", entries[0].Name())
	}
}

func TestExportBackupRejectsNormalizationVariantServiceAccounts(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	writeCredentialsFile(t, cfg.CredentialsDir(), round12NFCName, round11ServiceAccountJSON("a@example.com"))
	writeCredentialsFile(t, cfg.CredentialsDir(), round12NFDName, round11ServiceAccountJSON("b@example.com"))
	entries, err := os.ReadDir(cfg.CredentialsDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Skipf("filesystem cannot hold NFC and NFD spellings as distinct files (%d entries)", len(entries))
	}

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict {
		t.Fatalf("export with NFC/NFD SA pair: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "invalid_credentials_filename") ||
		!strings.Contains(body, "normalization") ||
		!strings.Contains(body, "rename") {
		t.Fatalf("export refusal is not clear/actionable: %s", body)
	}
}

func TestExportBackupSingleNFDServiceAccountPreserved(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	writeCredentialsFile(t, cfg.CredentialsDir(), round12NFDName, round11ServiceAccountJSON("a@example.com"))

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("export with single NFD SA filename: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var backup backupFile
	if err := json.Unmarshal(rec.Body.Bytes(), &backup); err != nil {
		t.Fatal(err)
	}
	if len(backup.ServiceAccounts) != 1 {
		t.Fatalf("exported service accounts = %v, want exactly one", backup.ServiceAccounts)
	}
	for name := range backup.ServiceAccounts {
		if foldServiceAccountFilename(name) != foldServiceAccountFilename(round12NFDName) {
			t.Fatalf("exported service account name %q is not the café.json slot", name)
		}
	}
	if _, err := validateBackup(&backup); err != nil {
		t.Fatalf("exported backup fails its own validator: %v", err)
	}
}

// Round 12 #2: top-level config/token keys that differ only in
// invalid UTF-8 bytes decode (after U+FFFD repair) to the same
// map key, so reading the store into a map for export silently
// dropped one entry while the surviving set still validated.
// The raw bytes must be checked with a streaming decoder before
// the map decode, and export must refuse clearly.
func TestReadRawObjectRejectsDuplicateAfterUTF8Repair(t *testing.T) {
	write := func(t *testing.T, name, content string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	duplicates := map[string]string{
		"invalid UTF-8 variants": "{\"extra\xff\":1,\"extra\xfe\":2}",
		"exact duplicate":        `{"extra":1,"extra":2}`,
		"escaped duplicate":      `{"extra":1,"extr\u0061":2}`,
		"literal vs repaired":    "{\"extra\ufffd\":1,\"extra\xff\":2}",
		"token account variants": "{\"a\xff@example.com\":{},\"a\xfe@example.com\":{}}",
	}
	for name, content := range duplicates {
		t.Run(name, func(t *testing.T) {
			_, err := readRawObject(write(t, "oauth_config.json", content))
			if !errors.Is(err, errDuplicateTopLevelKey) {
				t.Fatalf("readRawObject(%q) err = %v, want errDuplicateTopLevelKey", content, err)
			}
			if !strings.Contains(err.Error(), "oauth_config.json") ||
				!strings.Contains(err.Error(), "export again") {
				t.Fatalf("refusal is not clear/actionable: %v", err)
			}
		})
	}
	// The duplicate-after-repair pair is reported as a duplicate
	// even though both keys are also individually invalid UTF-8:
	// the collapse is the defect that drops an entry.

	// A single invalid-UTF-8 key would be renamed by U+FFFD
	// repair, so it is refused too, with its raw bytes named.
	_, err := readRawObject(write(t, "oauth_tokens.json", "{\"a\xff@example.com\":{}}"))
	if !errors.Is(err, errInvalidUTF8TopLevelKey) {
		t.Fatalf("single invalid-UTF-8 key err = %v, want errInvalidUTF8TopLevelKey", err)
	}
	if !strings.Contains(err.Error(), `\xff`) || !strings.Contains(err.Error(), "oauth_tokens.json") {
		t.Fatalf("refusal does not identify the key/file: %v", err)
	}

	// No over-rejection: a literal U+FFFD key, the \ufffd escape,
	// distinct keys, and nested duplicate keys (preserved
	// byte-for-byte inside the RawMessage value) all read fine.
	ok := map[string]string{
		"literal replacement char": "{\"extra\ufffd\":1}",
		"escaped replacement char": `{"extra\ufffd":1}`,
		"distinct keys":            `{"a":1,"b":{"x":1,"x":2},"c":[1,{"y":2}]}`,
		"empty object":             `{}`,
	}
	for name, content := range ok {
		t.Run(name, func(t *testing.T) {
			out, err := readRawObject(write(t, "oauth_config.json", content))
			if err != nil {
				t.Fatalf("readRawObject(%q): %v", content, err)
			}
			if name == "distinct keys" && !strings.Contains(string(out["b"]), `"x":1,"x":2`) {
				t.Fatalf("nested value not preserved verbatim: %s", out["b"])
			}
		})
	}

	// Pre-existing corrupt/non-object behavior is unchanged, and a
	// missing file still reads as an empty object.
	for name, content := range map[string]string{
		"not json":      "{nope",
		"array":         `[1,2]`,
		"null":          `null`,
		"trailing data": `{"a":1} {"b":2}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := readRawObject(write(t, "oauth_config.json", content)); err == nil {
				t.Fatalf("readRawObject(%q) succeeded, want corrupt error", content)
			}
		})
	}
	out, err := readRawObject(filepath.Join(t.TempDir(), "oauth_tokens.json"))
	if err != nil || len(out) != 0 {
		t.Fatalf("missing file: out=%v err=%v, want empty object", out, err)
	}
}

func TestExportBackupRefusesDuplicateAfterUTF8RepairTokenKeys(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	if err := os.WriteFile(tokensPath,
		[]byte("{\"a\xff@example.com\":{},\"a\xfe@example.com\":{}}"), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict {
		t.Fatalf("export with collapsing token keys: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "oauth_tokens.json") ||
		!strings.Contains(body, "export again") ||
		!strings.Contains(body, "duplicate_top_level_key") {
		t.Fatalf("export refusal is not clear/actionable: %s", body)
	}
}

// strongTestConfigWithExtraKeys is strongTestConfig with extra raw
// top-level config entries spliced in before the file is loaded,
// so the duplicate/invalid keys are part of the loaded state (an
// external edit after load would trip the fingerprint preflight
// first and mask the read-time check).
func strongTestConfigWithExtraKeys(t *testing.T, extra string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	hash, err := crypto.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oauth_config.json")
	content := fmt.Sprintf(`{"secret_key":"353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a","token_encryption_key":"368301c2b7276bc34a983b3db7737af6cf03bb8826bd6365ef02143560e51f91","root_folder_id":"abc","admin_username":"admin","admin_password_hash":%q%s}`, hash, extra)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestExportBackupRefusesDuplicateAfterUTF8RepairConfigKeys(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfigWithExtraKeys(t, ",\"extra\xff\":1,\"extra\xfe\":2")

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusConflict {
		t.Fatalf("export with collapsing config keys: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "oauth_config.json") ||
		!strings.Contains(body, "export again") ||
		!strings.Contains(body, "duplicate_top_level_key") {
		t.Fatalf("export refusal is not clear/actionable: %s", body)
	}
}

func TestExportBackupLiteralReplacementCharConfigKeyPreserved(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfigWithExtraKeys(t, ",\"extra\ufffd\":1")

	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, stepUpReq("GET", "/api/admin/backup", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("export with literal U+FFFD config key: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var backup backupFile
	if err := json.Unmarshal(rec.Body.Bytes(), &backup); err != nil {
		t.Fatal(err)
	}
	if _, ok := backup.Config["extra\ufffd"]; !ok {
		t.Fatalf("exported config keys = %v, want the literal U+FFFD key preserved", backup.Config)
	}
}
