package handlers

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
)

// Export passphrase strength: common patterns and short
// low-class passphrases are weak even at the length floor.
func TestBackupPassphraseWeakRound32(t *testing.T) {
	weak := []string{
		"Password123!",   // common word, 12 bytes
		"qwerty123456",   // keyboard walk / common
		"letmein12345",   // common
		"abcdefghijkl",   // single class + sequence
		"abcd1234EFGH",   // sequence run
		"correct horse",  // 13 bytes, 2 classes (lower+space)
		"abcabcabcabc",   // repetitive
		"DriveStash2026!", // app name
	}
	for _, p := range weak {
		if !backupPassphraseWeak(p) {
			t.Errorf("backupPassphraseWeak(%q) = false, want weak", p)
		}
	}
	strong := []string{
		"correct backup passphrase",          // long passphrase
		"Tr7!kQ9#mZ2$xW",                     // 14 bytes, 4 classes, no pattern
		"aB3!xY9#qW7&zK4",                    // 16 bytes mixed
		"the password is a long sentence ok", // common word but >= 20 bytes
	}
	for _, p := range strong {
		if backupPassphraseWeak(p) {
			t.Errorf("backupPassphraseWeak(%q) = true, want accepted", p)
		}
	}
}

// Envelope header parse rejects missing/garbage/truncated
// ciphertext before step-up/argon2.
func TestParseBackupEnvelopeHeaderCiphertext(t *testing.T) {
	env := map[string]interface{}{
		"format":  backupEnvelopeFormat,
		"version": 1,
		"kdf": map[string]interface{}{
			"name": "argon2id", "time": 3, "memory_kib": 65536,
			"parallelism": 4,
			"salt":        base64.StdEncoding.EncodeToString(make([]byte, 16)),
		},
		"cipher": map[string]interface{}{
			"name":  "aes-256-gcm",
			"nonce": base64.StdEncoding.EncodeToString(make([]byte, 12)),
		},
	}
	for name, ciphertext := range map[string]string{
		"missing":    "",
		"not base64": "!!!not-base64!!!",
		"truncated":  base64.StdEncoding.EncodeToString(make([]byte, 8)),
		"tag only":   base64.StdEncoding.EncodeToString(make([]byte, 16)),
	} {
		env["ciphertext"] = ciphertext
		data, _ := json.Marshal(env)
		if _, err := parseBackupEnvelopeHeader(data); err == nil {
			t.Errorf("%s ciphertext: header parsed, want rejection", name)
		}
	}
	env["ciphertext"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	data, _ := json.Marshal(env)
	if _, err := parseBackupEnvelopeHeader(data); err != nil {
		t.Errorf("well-formed envelope: %v, want accepted", err)
	}
}

// Reseal: legacy plaintext fields seal BOUND, FEFF-edged keys
// normalize to the canonical account key, and the result opens
// under the canonical binding.
func TestResealPreservedTokensBoundAndFEFF(t *testing.T) {
	currentKey := "current-token-key-0123456789abcdef"
	backupKey := "eb0106552b748dd873241cf72f319034e6bece6117616f27dc74a200bdf7fe9b"
	store := map[string]map[string]string{
		"\uFEFFUser@Example.com": {
			"token":         "plain-access-token",
			"refresh_token": "plain-refresh-token",
			"client_secret": "plain-client-secret",
		},
	}
	prev, _ := json.Marshal(store)
	out, readable, unreadable, err := resealPreservedTokens(prev, currentKey, backupKey)
	if err != nil {
		t.Fatal(err)
	}
	if readable != 1 || unreadable != 0 || out == nil {
		t.Fatalf("readable=%d unreadable=%d out=%v", readable, unreadable, out != nil)
	}
	var records map[string]map[string]string
	if err := json.Unmarshal(out, &records); err != nil {
		t.Fatal(err)
	}
	rec, ok := records["user@example.com"]
	if !ok {
		t.Fatalf("canonical key missing, keys: %v", records)
	}
	aead, err := crypto.NewSecretAEAD(backupKey)
	if err != nil {
		t.Fatal(err)
	}
	for field, want := range map[string]string{
		"token": "plain-access-token", "refresh_token": "plain-refresh-token",
		"client_secret": "plain-client-secret",
	} {
		sealed := rec[field]
		if !crypto.IsEncryptedSecret(sealed) {
			t.Errorf("%s not sealed: %q", field, sealed)
		}
		plain, err := crypto.DecryptSecretBound(aead, sealed, "drive:user@example.com:"+field)
		if err != nil || plain != want {
			t.Errorf("%s bound decrypt = %q, %v; want %q", field, plain, err, want)
		}
		// Bound means transplant to another field fails.
		if _, err := crypto.DecryptSecretBound(aead, sealed, "drive:user@example.com:other"); err == nil {
			t.Errorf("%s transplant to other field decrypted, want bound failure", field)
		}
	}
	// Duplicate-after-normalization refused.
	dup, _ := json.Marshal(map[string]map[string]string{
		"user@example.com":       {"refresh_token": "a"},
		"\uFEFFuser@example.com": {"refresh_token": "b"},
	})
	if _, _, _, err := resealPreservedTokens(dup, currentKey, backupKey); err == nil ||
		!strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate normalized keys: err = %v, want refusal", err)
	}
}

// Journal-pending pre-check answers 503 import_journal_pending.
func TestJournalPendingBlock(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	path := filepath.Join(dir, "oauth_config.json")
	content := `{"secret_key":"353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a","token_encryption_key":"368301c2b7276bc34a983b3db7737af6cf03bb8826bd6365ef02143560e51f91","root_folder_id":"abc"}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if journalPendingBlock(cfg, rec) {
		t.Fatal("blocked without pending journal")
	}
	cfg.MarkJournalPending()
	rec = httptest.NewRecorder()
	if !journalPendingBlock(cfg, rec) {
		t.Fatal("not blocked with pending journal")
	}
	if rec.Code != http.StatusServiceUnavailable ||
		!strings.Contains(rec.Body.String(), "import_journal_pending") {
		t.Errorf("got %d %s, want 503 import_journal_pending", rec.Code, rec.Body)
	}
	// Settings GET surfaces the pending state.
	rec = httptest.NewRecorder()
	GetSettings(cfg).ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/settings", nil))
	if !strings.Contains(rec.Body.String(), `"journal_pending":true`) {
		t.Errorf("settings payload lacks journal_pending: %s", rec.Body)
	}
}
