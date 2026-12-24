package handlers

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
)

// Round 4 M6: passphrase rules hold at every length, fold
// leet/separators, and measure runes, not bytes.
func TestBackupPassphraseWeakRound4(t *testing.T) {
	weak := []string{
		"Password123!Password123!", // repetition of a common unit
		"passwordpassword123!",     // common twice, no waiver
		"P@ssw0rd123!",             // leet-folded common
		"Ch@ng3Me123!x",            // leet-folded changeme
		"pass-word123!A",           // separator-folded common
		"Hello123!xyzA",            // off-list common word
		"jakarta123!A",             // place name
		"bismillah123!",            // common phrase word
		"abcdefghijklmnop",         // 16-rune sequence, 1 class
		"asdfghjklzxcvbnm",         // keyboard rows
		"AbCdEfGh123!",             // constant-step sequence
		"acegikmoQ1!x",             // step-2 sequence
		"🔐🔑🗝️🚪",                    // 4 emoji: byte length is not strength
		"αβγδεζηθικλμ",             // Greek sequence, 12 runes
		"密码短语测试",                   // 6 CJK runes
	}
	for _, p := range weak {
		if !backupPassphraseWeak(p) {
			t.Errorf("backupPassphraseWeak(%q) = false, want weak", p)
		}
	}
	strong := []string{
		"correct horse battery staple",
		"Tr7!kQ9#mZ2$xW",
		"the password is a long sentence ok",
		"hello there general kenobi friend",
	}
	for _, p := range strong {
		if backupPassphraseWeak(p) {
			t.Errorf("backupPassphraseWeak(%q) = true, want accepted", p)
		}
	}
}

// Round 4 M6: NFC normalization makes composed/decomposed forms
// the same key, and a legacy envelope encrypted with the raw
// decomposed form still decrypts.
func TestBackupEnvelopeNFC(t *testing.T) {
	composed := "caf\u00e9 passphrase \u00fcber stark"
	decomposed := "cafe\u0301 passphrase u\u0308ber stark"
	if normalizeBackupPassphrase(decomposed) != composed {
		t.Fatal("NFC normalization mismatch")
	}
	env, err := encryptBackupEnvelope([]byte(`{"ok":true}`), decomposed)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{composed, decomposed} {
		plain, err := decryptBackupEnvelope(env, p)
		if err != nil || string(plain) != `{"ok":true}` {
			t.Errorf("decrypt with %q: %v %q", p, err, plain)
		}
	}
	// Legacy raw-form envelope: build one deriving from the
	// decomposed bytes directly.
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
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := decryptBackupEnvelope(raw, decomposed)
	if err != nil || string(plain) != `{"legacy":true}` {
		t.Errorf("legacy decomposed decrypt: %v %q", err, plain)
	}
}

// Round 4 M5 / round 5 M2: per-session cap of one derivation,
// keyed on the VERIFIED session jti — the same token presented
// as Bearer vs cookie (plus dummy session cookies) is one
// session; other sessions unaffected; release idempotent.
func TestBackupArgon2PerSessionCapAndIdempotentRelease(t *testing.T) {
	cfg := strongTestConfig(t)
	mkToken := func() string {
		token, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	bearer := func(token string) *http.Request {
		r := httptest.NewRequest("GET", "/api/admin/backup", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		return r
	}
	tokenA, tokenB, tokenC, tokenD := mkToken(), mkToken(), mkToken(), mkToken()
	releaseA, ok := acquireBackupArgon2Wait(cfg, bearer(tokenA), 64<<10, 0)
	if !ok {
		t.Fatal("first acquire failed")
	}
	// Same session, cookie presentation + dummy session cookie:
	// still the same verified jti, still capped.
	cookieReq := httptest.NewRequest("GET", "/api/admin/backup", nil)
	cookieReq.AddCookie(&http.Cookie{Name: "__Host-drivestash_session", Value: tokenA})
	cookieReq.AddCookie(&http.Cookie{Name: "dummy_session", Value: "attacker-controlled"})
	if _, ok := acquireBackupArgon2Wait(cfg, cookieReq, 64<<10, 0); ok {
		t.Fatal("same session (cookie presentation) acquired a second slot")
	}
	releaseB, ok := acquireBackupArgon2Wait(cfg, bearer(tokenB), 64<<10, 0)
	if !ok {
		t.Fatal("other session blocked by per-session cap")
	}
	releaseA()
	releaseA() // idempotent: must not steal B's slot or block
	releaseC, ok := acquireBackupArgon2Wait(cfg, bearer(tokenC), 64<<10, 0)
	if !ok {
		t.Fatal("slot not freed by release")
	}
	if _, ok := acquireBackupArgon2Wait(cfg, bearer(tokenD), 64<<10, 0); ok {
		t.Fatal("global cap exceeded after double release")
	}
	releaseB()
	releaseC()
	// A >64MiB derivation claims both global slots.
	releaseBig, ok := acquireBackupArgon2Wait(cfg, bearer(tokenA), 256<<10, 0)
	if !ok {
		t.Fatal("big-memory acquire failed")
	}
	if _, ok := acquireBackupArgon2Wait(cfg, bearer(tokenB), 64<<10, 0); ok {
		t.Fatal("second derivation ran beside a 256MiB derivation")
	}
	releaseBig()
}

// Round 4 M1/M4: prepared journal-pending blocks export, import,
// OAuth validate and OAuth login explicitly (503, before step-up).
func TestJournalPendingBlocksExportImportValidateOAuthLogin(t *testing.T) {
	cfg := strongTestConfig(t)
	cfg.MarkJournalPending()
	pool := drive.NewPool(cfg)
	cases := []struct {
		name    string
		handler http.Handler
		req     *http.Request
	}{
		{"export", ExportBackup(cfg), httptest.NewRequest("GET", "/api/admin/backup", nil)},
		{"import", ImportBackup(cfg, pool), httptest.NewRequest("POST", "/api/admin/backup", strings.NewReader("{}"))},
		{"validate", ValidateOAuth(cfg), httptest.NewRequest("POST", "/api/admin/oauth/validate", strings.NewReader("{}"))},
		{"oauth-login", OAuthLogin(cfg, pool), httptest.NewRequest("GET", "/api/auth/google", nil)},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		tc.handler.ServeHTTP(rec, tc.req)
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "import_journal_pending") {
			t.Errorf("%s during journal-pending: %d (%s), want 503 import_journal_pending", tc.name, rec.Code, rec.Body.String())
		}
	}
}

// Round 4 M3: health exposes journal state to authenticated
// callers only; logout revocation works during journal-pending
// (memory overlay) and the token stays dead.
func TestHealthJournalPendingAndLogoutDuringPending(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	cfg.MarkJournalPending()
	// Unauthenticated: minimal, no journal state.
	rec := httptest.NewRecorder()
	Health(cfg, pool).ServeHTTP(rec, httptest.NewRequest("GET", "/api/health", nil))
	if strings.Contains(rec.Body.String(), "journal") {
		t.Errorf("unauthenticated health leaks journal state: %s", rec.Body.String())
	}
	// Authenticated: journal_pending visible.
	req := httptest.NewRequest("GET", "/api/health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	Health(cfg, pool).ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `"journal_pending":true`) {
		t.Errorf("authenticated health missing journal_pending: %s", rec.Body.String())
	}
	// Logout during pending succeeds and kills the token.
	req = httptest.NewRequest("POST", "/api/auth/logout", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	Logout(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout during journal-pending: %d (%s)", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest("GET", "/api/health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	Health(cfg, pool).ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "journal_pending") {
		t.Errorf("revoked token still authenticated after logout: %s", rec.Body.String())
	}
}

// Round 4 M3: a valid TOTP code during journal-pending gets the
// distinct 503 (not "code incorrect") and is not consumed.
func TestLoginTOTPJournalPendingDistinct(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if _, err := cfg.EnableTOTP(secret, 0); err != nil {
		t.Fatal(err)
	}
	cfg.MarkJournalPending()
	code, err := crypto.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	body := `{"password":"` + testAdminPassword + `","totp_code":"` + code + `"}`
	req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	Login(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "import_journal_pending") {
		t.Fatalf("login TOTP during pending: %d (%s), want 503 import_journal_pending", rec.Code, rec.Body.String())
	}
	if _, counter := cfg.TOTPState(); counter != 0 {
		t.Errorf("TOTP counter consumed during pending: %d, want 0", counter)
	}
}

// Round 4 low: placeholder OAuth origin is blanked in /config.js.
func TestConfigJSBlanksPlaceholderOAuthOrigin(t *testing.T) {
	cfg := strongTestConfig(t)
	// strongTestConfig has no redirect URI; set a placeholder one
	// via a fresh config file is heavy — the helper is unit-tested
	// directly instead.
	if got := trustedOAuthOrigin("https://example.com/cb"); got != "" {
		t.Errorf("trustedOAuthOrigin(example.com) = %q, want blank", got)
	}
	if got := trustedOAuthOrigin("https://panel.example.net/cb"); got != "" {
		t.Errorf("trustedOAuthOrigin(example.net) = %q, want blank", got)
	}
	if got := trustedOAuthOrigin("https://vault.test/cb"); got != "https://vault.test" {
		t.Errorf("trustedOAuthOrigin(real) = %q, want origin", got)
	}
	_ = cfg
}
