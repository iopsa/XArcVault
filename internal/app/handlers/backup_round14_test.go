package handlers

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base32"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
)

// Round 14 backup fixes: capped indented marshal (H1),
// non-regular state files (H2), admin_domain_only lockout on
// import (M1), weak keys rejected on import only (M2),
// ambiguous journal commit durability (M3), RSA key bounds
// (M4), snapshot aggregate precheck + unmanaged service
// accounts (M5), TOTP secret cap on import (Low).

const (
	round14StrongSecretKey = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	round14StrongTokenKey  = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	// Long but human-chosen: WeakSecretKey must flag both.
	round14WeakSecretKey = "backup-secret-key-0123456789abcde"
	round14WeakTokenKey  = "backup-token-key-0123456789abcdef"
)

var round14PasswordHash = func() string {
	hash, err := crypto.HashPassword(testAdminPassword)
	if err != nil {
		panic(err)
	}
	return hash
}()

func round14Backup(t *testing.T, overrides map[string]interface{}) *backupFile {
	t.Helper()
	if crypto.WeakSecretKey(round14StrongSecretKey) || crypto.WeakSecretKey(round14StrongTokenKey) {
		t.Fatal("round14 strong fixture keys must not be weak")
	}
	cfgObj := map[string]interface{}{
		"secret_key":           round14StrongSecretKey,
		"token_encryption_key": round14StrongTokenKey,
		"admin_username":       "admin",
		"admin_password_hash":  round14PasswordHash,
		"session_version":      0,
	}
	for k, v := range overrides {
		if v == nil {
			delete(cfgObj, k)
		} else {
			cfgObj[k] = v
		}
	}
	configRaw := make(map[string]json.RawMessage, len(cfgObj))
	for k, v := range cfgObj {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		configRaw[k] = raw
	}
	return &backupFile{
		Version:         1,
		ExportedAt:      "2026-12-19T00:00:00Z",
		Warning:         backupWarning,
		Config:          configRaw,
		Tokens:          map[string]json.RawMessage{},
		ServiceAccounts: map[string]json.RawMessage{},
	}
}

func round14BackupJSON(t *testing.T, overrides map[string]interface{}) string {
	t.Helper()
	merged := map[string]interface{}{
		"secret_key":           round14StrongSecretKey,
		"token_encryption_key": round14StrongTokenKey,
	}
	for k, v := range overrides {
		merged[k] = v
	}
	return validBackupJSON(t, merged, "")
}

// H1: the capped marshal is byte-identical to MarshalIndent for
// values under the cap, including raw values with duplicate
// keys, empty containers, HTML-escaped and non-ASCII strings.
func TestRound14MarshalIndentCappedExactBytes(t *testing.T) {
	backup := round14Backup(t, nil)
	backup.Config["nested"] = json.RawMessage(`{"a":[1,2,{"b":"<x>& "}], "a":{}, "empty":[], "s":"café \"q\" \\ \n"}`)
	backup.Tokens["a@example.com"] = json.RawMessage(`{"refresh_token":"enc:v1:x","scopes":["https://www.googleapis.com/auth/drive"],"extra":{"deep":[[[{"k":true}]]]}}`)
	backup.Warnings = []string{"one <warning>", "two"}
	var env backupEnvelope
	env.Format = backupEnvelopeFormat
	env.Version = backupEnvelopeVersion
	env.KDF.Name = "argon2id"
	env.KDF.Time = backupKDFTime
	env.KDF.MemoryKiB = backupKDFMemoryKiB
	env.KDF.Parallelism = backupKDFParallelism
	env.KDF.Salt = "c2FsdA=="
	env.Cipher.Name = "aes-256-gcm"
	env.Cipher.Nonce = "bm9uY2U="
	env.Ciphertext = "Y2lwaGVydGV4dA=="
	values := []interface{}{
		backup,
		env,
		backup.Config,
		backup.Tokens,
		map[string]drive.TokenRecord{
			"a@example.com": {
				Token: "t", RefreshToken: "r", Scopes: nil,
				Extra: map[string]json.RawMessage{"x": json.RawMessage(`{"deep":[[1],[2,{}]]}`)},
			},
			"b@example.com": {Scopes: []string{}},
		},
		[]string{"<a>", "b c", ""},
		"plain <string> & \"quotes\"",
		map[string]json.RawMessage{"dup": json.RawMessage(`{"a":1,"a":2}`), "empty": json.RawMessage(`{}`), "arr": json.RawMessage(`[[]]`)},
	}
	for i, v := range values {
		want, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatalf("value %d: MarshalIndent: %v", i, err)
		}
		got, err := marshalIndentCapped(v, maxBackupBytes)
		if err != nil {
			t.Fatalf("value %d: marshalIndentCapped: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("value %d: capped marshal differs:\n got %s\nwant %s", i, got, want)
		}
	}
}

// H1: a deeply nested raw value whose indented form expands
// past the cap is refused by estimate, and the export path
// turns that into the clean backup_too_large refusal.
func TestRound14MarshalIndentCappedRejectsExpansion(t *testing.T) {
	nested := json.RawMessage(strings.Repeat("[", 3000) + "1" + strings.Repeat("]", 3000))
	if _, err := marshalIndentCapped(map[string]json.RawMessage{"x": nested}, 1<<20); !errors.Is(err, errIndentedJSONTooLarge) {
		t.Fatalf("nested expansion err = %v, want errIndentedJSONTooLarge", err)
	}
	if _, err := marshalIndentCapped(map[string]string{"x": strings.Repeat("a", 100)}, 10); !errors.Is(err, errIndentedJSONTooLarge) {
		t.Fatalf("small cap err = %v, want errIndentedJSONTooLarge", err)
	}

	backup := round14Backup(t, nil)
	backup.Config["nested"] = json.RawMessage(strings.Repeat("[", 4000) + "1" + strings.Repeat("]", 4000))
	if _, err := marshalAndValidateExportBackup(backup); !errors.Is(err, errExportBackupTooLarge) {
		t.Fatalf("export expansion err = %v, want errExportBackupTooLarge", err)
	}
}

// H1 import side: a backup whose config indent-expands past the
// state-file cap is a clean 400, nothing installed.
func TestRound14ImportRejectsConfigExpansion(t *testing.T) {
	resetAuthLimitersForTest()
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("ADMIN_DOMAIN_ONLY", "")
	cfg := strongTestConfig(t)
	body := round14BackupJSON(t, nil)
	// Wide and deep (under the raw-key nesting cap): ~100k
	// scalar lines at an average indent of ~200 bytes expand
	// the ~200 KiB raw value past the 16 MiB restored-file cap.
	nested := "1"
	for i := 0; i < 200; i++ {
		nested = "[" + nested + strings.Repeat(",0", 500) + "]"
	}
	body = strings.Replace(body, `},"tokens"`, `,"nested":`+nested+`},"tokens"`, 1)
	rec := httptest.NewRecorder()
	ImportBackup(cfg, drive.NewPool(cfg)).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "expand past") {
		t.Fatalf("config expansion import: got %d (%s), want 400 expand-past refusal", rec.Code, rec.Body.String())
	}
}

// H2: non-regular state files are refused without blocking or
// slurping; symlink-to-regular and missing keep working.
func TestRound14ReadStateFileCappedNonRegular(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "oauth_config.json")
	if err := os.WriteFile(regular, []byte(`{"a":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := readStateFileCapped(regular, 1024); err != nil || string(data) != `{"a":1}` {
		t.Fatalf("regular read = %q, %v", data, err)
	}
	if _, err := readStateFileCapped(filepath.Join(dir, "missing.json"), 1024); !os.IsNotExist(err) {
		t.Fatalf("missing read err = %v, want IsNotExist", err)
	}
	if _, err := readStateFileCapped(regular, 4); !errors.Is(err, errStateFileTooLarge) {
		t.Fatalf("oversize read err = %v, want errStateFileTooLarge", err)
	}
	if _, err := readStateFileCapped(dir, 1024); err == nil {
		t.Fatal("directory read succeeded, want refusal")
	} else if runtime.GOOS != "windows" && !errors.Is(err, errStateFileNotRegular) {
		t.Fatalf("directory read err = %v, want errStateFileNotRegular", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	if data, err := readStateFileCapped(link, 1024); err != nil || string(data) != `{"a":1}` {
		t.Fatalf("symlink-to-regular read = %q, %v", data, err)
	}
	zero := filepath.Join(dir, "zero.json")
	if err := os.Symlink("/dev/zero", zero); err != nil {
		t.Fatal(err)
	}
	if _, err := readStateFileCapped(zero, 1024); !errors.Is(err, errStateFileNotRegular) {
		t.Fatalf("symlink-to-/dev/zero err = %v, want errStateFileNotRegular", err)
	}
	fifo := filepath.Join(dir, "fifo.json")
	if err := exec.Command("mkfifo", fifo).Run(); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readStateFileCapped(fifo, 1024)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errStateFileNotRegular) {
			t.Fatalf("FIFO read err = %v, want errStateFileNotRegular", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("FIFO read blocked; O_NONBLOCK missing")
	}
}

// M1: admin_domain_only=true into a loopback-only install is
// refused on import (export validation still accepts it); an
// ADMIN_DOMAIN_ONLY env override makes the import safe.
func TestRound14ImportAdminDomainOnlyLockout(t *testing.T) {
	resetAuthLimitersForTest()
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("ADMIN_DOMAIN_ONLY", "")
	cfg := strongTestConfig(t)
	if cfg.AppDomainSet() {
		t.Fatal("APP_DOMAIN unexpectedly set")
	}
	backup := round14Backup(t, map[string]interface{}{"admin_domain_only": true})
	if _, err := validateBackup(backup); err != nil {
		t.Fatalf("export-direction validateBackup(admin_domain_only): %v", err)
	}
	if _, err := validateBackupForImport(backup, cfg); err == nil ||
		!strings.Contains(err.Error(), "APP_DOMAIN") {
		t.Fatalf("validateBackupForImport(admin_domain_only, no APP_DOMAIN) = %v, want APP_DOMAIN refusal", err)
	}
	// Legacy string form is judged by value too.
	legacy := round14Backup(t, map[string]interface{}{"admin_domain_only": "yes"})
	if _, err := validateBackupForImport(legacy, cfg); err == nil {
		t.Fatal("validateBackupForImport(admin_domain_only=yes) succeeded, want refusal")
	}
	body := round14BackupJSON(t, map[string]interface{}{"admin_domain_only": true})
	rec := httptest.NewRecorder()
	ImportBackup(cfg, drive.NewPool(cfg)).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "APP_DOMAIN") {
		t.Fatalf("domain-only import: got %d (%s), want 400 naming APP_DOMAIN", rec.Code, rec.Body.String())
	}
	if cfg.AdminDomainOnly() {
		t.Fatal("admin_domain_only was installed by the refused import")
	}

	// Env override: ADMIN_DOMAIN_ONLY=false wins over the file,
	// so the same backup imports safely.
	resetAuthLimitersForTest()
	t.Setenv("ADMIN_DOMAIN_ONLY", "false")
	cfg2 := strongTestConfig(t)
	rec = httptest.NewRecorder()
	ImportBackup(cfg2, drive.NewPool(cfg2)).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("domain-only import with env override: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if cfg2.AdminDomainOnly() {
		t.Fatal("env override lost to imported admin_domain_only")
	}
}

// M2: weak-but-long keys are refused on import, accepted on
// export (legacy migration), for both keys independently.
func TestRound14WeakKeysImportOnly(t *testing.T) {
	for name, overrides := range map[string]map[string]interface{}{
		"weak secret": {"secret_key": round14WeakSecretKey},
		"weak token":  {"token_encryption_key": round14WeakTokenKey},
	} {
		backup := round14Backup(t, overrides)
		if _, err := validateBackup(backup); err != nil {
			t.Errorf("%s: export-direction validateBackup = %v, want nil", name, err)
		}
		if _, err := marshalAndValidateExportBackup(backup); err != nil {
			t.Errorf("%s: marshalAndValidateExportBackup = %v, want nil (legacy export)", name, err)
		}
		if _, err := validateBackupForImport(round14Backup(t, overrides), nil); err == nil ||
			!strings.Contains(err.Error(), "too weak") {
			t.Errorf("%s: validateBackupForImport = %v, want too-weak refusal", name, err)
		}
	}
	if _, err := validateBackupForImport(round14Backup(t, nil), nil); err != nil {
		t.Fatalf("strong keys import validation: %v", err)
	}
}

// M3: the ambiguous-commit branch keys off the durable-marker
// check; pin its two states.
func TestRound14ImportJournalMarkerDurableStates(t *testing.T) {
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("ADMIN_DOMAIN_ONLY", "")
	cfg := strongTestConfig(t)
	if importJournalMarkerPresent(cfg) {
		t.Fatal("marker reported present with no marker file")
	}
	marker := config.ImportJournalCommittedMarkerPath(cfg.ConfigPath())
	if err := os.WriteFile(marker, []byte("committed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !importJournalMarkerPresent(cfg) {
		t.Fatal("marker not reported present after creating it")
	}
}

// M4: oversized PEM refused before parsing, oversized modulus
// refused before Validate, normal Google-sized key passes.
func TestRound14ServiceAccountPrivateKeyBounds(t *testing.T) {
	if err := validateServiceAccountPrivateKey(testSAPrivateKeyPEM); err != nil {
		t.Fatalf("normal 2048-bit key: %v", err)
	}
	oversized := testSAPrivateKeyPEM + strings.Repeat("# padding to push the PEM past the cap\n", 300)
	if len(oversized) <= maxServiceAccountPrivateKeyBytes {
		t.Fatal("oversized fixture is not oversized")
	}
	if err := validateServiceAccountPrivateKey(oversized); err == nil ||
		!strings.Contains(err.Error(), "over the") {
		t.Fatalf("oversized PEM err = %v, want length-cap refusal", err)
	}
	// A structurally parseable PKCS#1 key with a >8192-bit
	// modulus but a small PEM: refused on BitLen, not Validate.
	bigKey := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 9000), E: 65537},
		D:         big.NewInt(1),
		Primes:    []*big.Int{big.NewInt(1), big.NewInt(1)},
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(bigKey),
	}))
	if len(pemText) > maxServiceAccountPrivateKeyBytes {
		t.Fatalf("big-modulus fixture PEM is %d bytes, over the length cap; test would not reach BitLen", len(pemText))
	}
	// The PKCS#1 parser may reject this inconsistent key before
	// the BitLen check (it validates on parse); either refusal
	// is fine — the length cap above is what bounds the parse
	// and Validate cost, and the BitLen bound catches a valid
	// >8192-bit key whose PEM still fits the length cap.
	if err := validateServiceAccountPrivateKey(pemText); err == nil {
		t.Fatal("big-modulus key accepted, want refusal")
	}
}

// M5: an unmanaged (absent service_accounts) import neither
// reads nor fails on the existing service-account set, while a
// managed import still refuses an oversized set.
func TestRound14ImportUnmanagedServiceAccountsSkipsSnapshot(t *testing.T) {
	resetAuthLimitersForTest()
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("ADMIN_DOMAIN_ONLY", "")
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// 33 sparse 1 MiB candidates: over the 32 MiB aggregate
	// snapshot cap if read, invisible if skipped.
	for i := 0; i < 33; i++ {
		path := filepath.Join(cfg.CredentialsDir(), fmt.Sprintf("sa%02d.json", i))
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(1 << 20); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	body := round14BackupJSON(t, nil) // no service_accounts field
	rec := httptest.NewRecorder()
	ImportBackup(cfg, nil).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("unmanaged-SA import over oversized SA set: got %d (%s), want 200", rec.Code, rec.Body.String())
	}

	resetAuthLimitersForTest()
	cfg2 := strongTestConfig(t)
	if err := os.MkdirAll(cfg2.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 33; i++ {
		path := filepath.Join(cfg2.CredentialsDir(), fmt.Sprintf("sa%02d.json", i))
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(1 << 20); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	managed := strings.TrimSuffix(round14BackupJSON(t, nil), "}") + `,"service_accounts":{}}`
	rec = httptest.NewRecorder()
	ImportBackup(cfg2, nil).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", managed))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "service_accounts_too_large") {
		t.Fatalf("managed-SA import over oversized SA set: got %d (%s), want 409 service_accounts_too_large", rec.Code, rec.Body.String())
	}
}

// M5: config+tokens+service-accounts aggregate over the journal
// cap is refused from stat/exact SA sizes before the token
// store is read into the snapshot.
func TestRound14ImportSnapshotAggregatePrecheck(t *testing.T) {
	resetAuthLimitersForTest()
	t.Setenv("APP_DOMAIN", "")
	t.Setenv("ADMIN_DOMAIN_ONLY", "")
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// Sparse 40 MiB token store (under the 48 MiB per-file cap).
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	f, err := os.Create(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(40 << 20); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	// ~10 MiB of valid service accounts: base64(40+10 MiB)
	// alone exceeds the 64 MiB journal cap.
	pad := strings.Repeat("a", 900_000)
	for i := 0; i < 11; i++ {
		raw, err := json.Marshal(map[string]string{
			"type":         "service_account",
			"project_id":   pad,
			"private_key":  testSAPrivateKeyPEM,
			"client_email": fmt.Sprintf("sa%02d@example.com", i),
			"token_uri":    "https://oauth2.googleapis.com/token",
		})
		if err != nil {
			t.Fatal(err)
		}
		writeCredentialsFile(t, cfg.CredentialsDir(), fmt.Sprintf("sa%02d.json", i), string(raw))
	}
	managed := strings.TrimSuffix(round14BackupJSON(t, nil), "}") + `,"service_accounts":{}}`
	rec := httptest.NewRecorder()
	ImportBackup(cfg, drive.NewPool(cfg)).ServeHTTP(rec, stepUpReq("POST", "/api/admin/backup", managed))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "import_journal_too_large") {
		t.Fatalf("aggregate snapshot import: got %d (%s), want 409 import_journal_too_large", rec.Code, rec.Body.String())
	}
	// Estimate helper sanity: small snapshot fits, huge does not.
	if est := importJournalSnapshotLowerBound(cfg, tokensPath, 1024, 1024, nil); est > maxImportJournalSnapshotBytes {
		t.Fatalf("small snapshot estimate %d over cap", est)
	}
	if est := importJournalSnapshotLowerBound(cfg, tokensPath, 30<<20, 30<<20, nil); est <= maxImportJournalSnapshotBytes {
		t.Fatalf("huge snapshot estimate %d under cap", est)
	}
}

// Low: TOTP secret over 64 decoded bytes refused on import,
// accepted on export; 64 bytes passes both.
func TestRound14TOTPSecretCapImportOnly(t *testing.T) {
	aead, err := crypto.NewSecretAEAD(round14StrongTokenKey)
	if err != nil {
		t.Fatal(err)
	}
	seal := func(n int) string {
		plain := strings.TrimRight(base32.StdEncoding.EncodeToString(make([]byte, n)), "=")
		sealed, err := crypto.EncryptSecretBound(aead, plain, config.ConfigTOTPSecretBinding)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	oversized := round14Backup(t, map[string]interface{}{
		"totp_secret":       seal(65),
		"totp_last_counter": 1,
	})
	// crypto caps TOTP decoding at 64 bytes, so the export
	// direction refuses it too (it could never verify); the
	// message must name the cap, not the 16-byte floor.
	if _, err := validateBackup(oversized); err == nil ||
		!strings.Contains(err.Error(), "64-byte maximum") {
		t.Fatalf("export-direction validateBackup(65-byte TOTP) = %v, want cap refusal", err)
	}
	if _, err := validateBackupForImport(oversized, nil); err == nil ||
		!strings.Contains(err.Error(), "64-byte maximum") {
		t.Fatalf("validateBackupForImport(65-byte TOTP) = %v, want cap refusal", err)
	}
	atCap := round14Backup(t, map[string]interface{}{
		"totp_secret":       seal(64),
		"totp_last_counter": 1,
	})
	if _, err := validateBackupForImport(atCap, nil); err != nil {
		t.Fatalf("validateBackupForImport(64-byte TOTP): %v", err)
	}
}
