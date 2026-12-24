package handlers

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"drivestash/internal/app/config"
)

// Round 5 M9: reversed/homoglyph/fullwidth/keyboard-column/
// step-3/near-repetition/invisible-padding passphrases are weak.
func TestBackupPassphraseWeakRound5(t *testing.T) {
	weak := []string{
		"drowssap123!Xy",                   // reversed common
		"pаssword123!Xy",                   // Cyrillic а homoglyph
		"ｐａｓｓｗｏｒｄ123!Xy",                   // fullwidth (NFKC)
		"passxword123!Xy",                  // inserted character
		"1qaz2wsx3edc!Q",                   // keyboard columns
		"adgjmpsvQ1!x",                     // step-3 sequence
		"Password123!Password124!",         // near-repetition
		"correct horse staple\u200b\u200b", // zero-width padding
		" correct horse battery staple",    // leading-space padding
		"correct horse battery staple ",    // trailing-space padding
	}
	for _, p := range weak {
		if !backupPassphraseWeak(p) {
			t.Errorf("backupPassphraseWeak(%q) = false, want weak", p)
		}
	}
	strong := []string{
		"correct horse battery staple",
		"the password is a long sentence ok",
		"Tr7!kQ9#mZ2$xW",
	}
	for _, p := range strong {
		if backupPassphraseWeak(p) {
			t.Errorf("backupPassphraseWeak(%q) = true, want accepted", p)
		}
	}
}

// Round 5 M1: a legacy envelope sealed with the decomposed
// passphrase form restores through the real path, where the
// header reader NFC-normalizes before decrypt.
func TestLegacyDecomposedPassphraseRealPath(t *testing.T) {
	decomposed := "cafe\u0301 passphrase u\u0308ber stark"
	// Legacy envelope sealed with the raw decomposed bytes
	// (pre-NFC build), built manually because the current
	// encrypt helper NFC-normalizes.
	var legacy backupEnvelope
	legacy.Format = backupEnvelopeFormat
	legacy.Version = backupEnvelopeVersion
	legacy.KDF.Name = "argon2id"
	legacy.KDF.Time = 3
	legacy.KDF.MemoryKiB = 64 << 10
	legacy.KDF.Parallelism = 4
	legacy.KDF.Salt = base64.StdEncoding.EncodeToString(make([]byte, 16))
	legacy.Cipher.Name = "aes-256-gcm"
	legacy.Cipher.Nonce = base64.StdEncoding.EncodeToString(make([]byte, 12))
	key, _, err := legacy.deriveKey(decomposed)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Ciphertext = base64.StdEncoding.EncodeToString(
		gcm.Seal(nil, make([]byte, 12), []byte(`{"legacy":true}`), legacy.aad()))
	envelope, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	// Real path: header carries the passphrase, reader NFCs it.
	req := httptest.NewRequest("POST", "/api/admin/backup", nil)
	req.Header.Set(backupPassphraseHeader,
		base64.StdEncoding.EncodeToString([]byte(decomposed)))
	passphrase, present, valid := backupPassphraseFromHeader(req)
	if !present || !valid {
		t.Fatal("passphrase header rejected")
	}
	if passphrase == decomposed {
		t.Fatal("header reader did not NFC-normalize; test premise broken")
	}
	env, err := parseBackupEnvelopeHeader(envelope)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := decryptParsedBackupEnvelope(env, passphrase)
	if err != nil || string(plain) != `{"legacy":true}` {
		t.Fatalf("legacy decomposed restore: %v %q", err, plain)
	}
}

// Round 5 perf/M7: a deferred step-up proof confirmed after the
// password rotated (generation change) or with a journal pending
// refuses under the lock (403/503), without consuming TOTP.
func TestStepUpProofGenerationAndJournalRecheck(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)

	req := stepUpReq("POST", "/api/admin/backup", "")
	rec := httptest.NewRecorder()
	proof, ok := verifyStepUpDeferred(cfg, rec, req, nil, stepUpBoth)
	if !ok {
		t.Fatalf("deferred verify failed: %d %s", rec.Code, rec.Body.String())
	}
	// Rotate the password: the proof's generation is stale.
	snap := cfg.SettingsSnapshot()
	next := snap
	hash, err := bcrypt.GenerateFromPassword([]byte("rotated-password-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	next.AdminPasswordHash = string(hash)
	unlock, err := cfg.LockWritesContext(req.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.ApplySettingsCASVersionedLocked(snap, next, true, "", 0, false, ""); err != nil {
		unlock()
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	if proof.confirmLocked(cfg, rec, req) {
		unlock()
		t.Fatal("stale-generation proof confirmed after password rotation")
	}
	unlock()
	if rec.Code != http.StatusForbidden {
		t.Fatalf("stale proof: got %d (%s), want 403", rec.Code, rec.Body.String())
	}

	// Journal pending at confirm time: 503, not 500.
	cfg2 := strongTestConfig(t)
	req2 := stepUpReq("POST", "/api/admin/backup", "")
	rec2 := httptest.NewRecorder()
	proof2, ok := verifyStepUpDeferred(cfg2, rec2, req2, nil, stepUpBoth)
	if !ok {
		t.Fatalf("deferred verify 2 failed: %d %s", rec2.Code, rec2.Body.String())
	}
	cfg2.MarkJournalPending()
	unlock2, err := cfg2.LockWritesContext(req2.Context())
	if err != nil {
		t.Fatal(err)
	}
	rec2 = httptest.NewRecorder()
	confirmed := proof2.confirmLocked(cfg2, rec2, req2)
	unlock2()
	if confirmed || rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("journal-pending confirm: confirmed=%v code=%d (%s), want 503",
			confirmed, rec2.Code, rec2.Body.String())
	}
}

// Round 5 perf: login with a >12-cost bcrypt hash rehashes at
// cost 10 (sessions not bumped), so later compares are bounded.
func TestLoginRehashesHighCostBcrypt(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	hash, err := bcrypt.GenerateFromPassword([]byte(testAdminPassword), 13)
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
	svBefore := cfg.SessionVersion()
	req := httptest.NewRequest("POST", "/api/auth/login",
		strings.NewReader(fmt.Sprintf(`{"password":%q}`, testAdminPassword)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	Login(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: got %d (%s)", rec.Code, rec.Body.String())
	}
	cost, err := bcrypt.Cost([]byte(cfg.SettingsSnapshot().AdminPasswordHash))
	if err != nil {
		t.Fatal(err)
	}
	if cost != 10 {
		t.Fatalf("hash cost after login = %d, want rehashed to 10", cost)
	}
	if cfg.SessionVersion() != svBefore {
		t.Fatal("rehash bumped session version")
	}
}
