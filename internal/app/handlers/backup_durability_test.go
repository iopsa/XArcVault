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
)

// encryptedBackupEnvelopeSize predicts the exact envelope length,
// so the export precheck neither refuses a backup that would fit
// nor passes one that would not.
func TestEncryptedBackupEnvelopeSizeExact(t *testing.T) {
	realDerive := backupArgon2IDKey
	backupArgon2IDKey = func(password, salt []byte, timeCost, memory uint32, threads uint8, keyLen uint32) []byte {
		return make([]byte, keyLen)
	}
	defer func() { backupArgon2IDKey = realDerive }()
	for _, n := range []int{0, 1, 2, 3, 100, 100000} {
		env, err := encryptBackupEnvelope(make([]byte, n), "correct backup passphrase")
		if err != nil {
			t.Fatal(err)
		}
		if got := encryptedBackupEnvelopeSize(n); got != len(env) {
			t.Errorf("plaintext %d: predicted %d, actual envelope %d", n, got, len(env))
		}
	}
}

// An encrypted export whose envelope would exceed the import
// limit is refused before any argon2 derivation (and, by
// construction, before the deferred TOTP code is consumed): the
// plaintext fits under the limit, base64 inflation pushes the
// envelope over it.
func TestExportEncryptedTooLargePrecheckNoArgon(t *testing.T) {
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// 80 service accounts padded to ~52 KiB each: ~4.2 MiB of
	// plaintext (under the 5 MiB limit), ~5.6 MiB enveloped.
	padding := strings.Repeat("p", 50<<10)
	for i := 0; i < 80; i++ {
		var obj map[string]interface{}
		raw := testServiceAccountJSONFor(fmt.Sprintf("sa%d@example.com", i))
		if err := json.Unmarshal([]byte(raw), &obj); err != nil {
			t.Fatal(err)
		}
		obj["padding"] = padding
		data, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(cfg.CredentialsDir(), fmt.Sprintf("sa%d.json", i))
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	realDerive := backupArgon2IDKey
	derivations := 0
	backupArgon2IDKey = func(password, salt []byte, timeCost, memory uint32, threads uint8, keyLen uint32) []byte {
		derivations++
		return make([]byte, keyLen)
	}
	defer func() { backupArgon2IDKey = realDerive }()

	req := stepUpReq("GET", "/api/admin/backup", "")
	req.Header.Set(backupPassphraseHeader,
		base64.StdEncoding.EncodeToString([]byte("correct backup passphrase")))
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "backup_too_large") {
		t.Fatalf("oversized encrypted export: got %d (%s), want 409 backup_too_large", rec.Code, rec.Body.String())
	}
	if derivations != 0 {
		t.Fatalf("argon2 ran %d times before the size refusal, want 0", derivations)
	}
}
