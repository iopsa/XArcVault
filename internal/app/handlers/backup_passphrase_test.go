package handlers

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/text/unicode/norm"

	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
	"drivestash/internal/app/middleware"
)

// Round 6 M8: passphrase-checker bypasses (long keyboard
// columns/numpad patterns past the scaled run limit,
// reversed+insertion, edit-distance-1 common words, small-caps
// homoglyphs, step-4 sequences, supplementary variation
// selectors and Hangul fillers, core+reverse) are weak, and
// the false rejects (legitimate ZWNJ/ZWJ, 12-rune four-class
// random under the old Shannon floor) are accepted.
func TestBackupPassphraseWeakRound6(t *testing.T) {
	weak := map[string]string{
		"long keyboard columns":    "1qaz2wsx3edc4rfv5tgb6yhn",
		"shifted keyboard columns": "!QAZ@WSX#EDC$RFV%TGB",
		"numpad columns":           "147258369!Kx",
		"numpad rows":              "789456123!Kx",
		"reversed with insertion":  "drowxssapK9!mQ",
		"substituted common word":  "passwprdK9!mQ2#",
		"deleted common word":      "paswordK9!mQ2#z",
		"small caps common word":   "ᴘᴀꜱꜱᴡᴏʀᴅK9!mQ2#",
		"step-4 sequence":          "aeimquyK9!mQ2#",
		"core plus reverse":        "Xk9!mQ2#zP7&&7Pz#2Qm!9kX",
		"core plus reverse padded": "abXk9!mQ2#zP7&-&7Pz#2Qm!9kX",
		"variation selector supp":  "Tr7!kQ9#mZ2$xW\U000e0100",
		"hangul choseong filler":   "Tr7!kQ9#mZ2$xW\u115f",
		"hangul jungseong filler":  "Tr7!kQ9#mZ2$xW\u1160",
		"hangul filler":            "Tr7!kQ9#mZ2$xW\u3164",
		"halfwidth hangul filler":  "Tr7!kQ9#mZ2$xW\uffa0",
		"zwnj padding at end":      "Tr7!kQ9#mZ2$xW\u200c",
		"zwj next to digit":        "Tr7\u200d9kQ9#mZ2$xW",
	}
	for name, p := range weak {
		if !backupPassphraseWeak(p) {
			t.Errorf("%s: backupPassphraseWeak(%q) = false, want weak", name, p)
		}
	}
	strong := map[string]string{
		// 12 runes, four classes, two repeated pairs: sample
		// entropy ~39 bits, under the old 40-bit floor.
		"12-rune four-class random": "Xk9!mQ2#Xk7&",
		"zwnj between letters":      "سلام\u200cدنیاKx9!mQ2#zP7&",
		"zwj between letters":       "Kx\u200dmQ9!zP2#vL7&nB",
		"zwj after indic mark":      "क्\u200dषmQ9!zP2#vL7&nB",
		"word passphrase":           "correct horse battery staple",
		"random mixed":              "Tr7!kQ9#mZ2$xW",
	}
	for name, p := range strong {
		if backupPassphraseWeak(p) {
			t.Errorf("%s: backupPassphraseWeak(%q) = true, want accepted", name, p)
		}
	}
}

// Round 6 M5: the argon2 per-session cap key must extract the
// token exactly as middleware.RequireAuth does — an empty
// Bearer header falls back to the session cookie — so the same
// session cannot key once on its jti and once on the client IP
// and occupy both global derivation slots.
func TestBackupArgon2SessionKeyEmptyBearerFallback(t *testing.T) {
	cfg := strongTestConfig(t)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	cookieReq := func() *http.Request {
		req := httptest.NewRequest("GET", "/api/admin/backup", nil)
		req.AddCookie(&http.Cookie{Name: middleware.SecureSessionCookieName, Value: token})
		return req
	}
	emptyBearerReq := cookieReq()
	emptyBearerReq.Header.Set("Authorization", "Bearer ")
	bearerReq := httptest.NewRequest("GET", "/api/admin/backup", nil)
	bearerReq.Header.Set("Authorization", "Bearer "+token)

	key := backupArgon2SessionKey(cfg, cookieReq())
	if !strings.HasPrefix(key, "jti:") {
		t.Fatalf("cookie session key = %q, want jti key", key)
	}
	if got := backupArgon2SessionKey(cfg, emptyBearerReq); got != key {
		t.Fatalf("empty-Bearer+cookie key = %q, want same as cookie key %q", got, key)
	}
	if got := backupArgon2SessionKey(cfg, bearerReq); got != key {
		t.Fatalf("Bearer key = %q, want same as cookie key %q", got, key)
	}

	// The cap itself: while the cookie presentation holds the
	// session slot, the empty-Bearer presentation of the same
	// session is refused, not granted the second global slot.
	release, ok := acquireBackupArgon2Wait(cfg, cookieReq(), backupKDFMemoryKiB, 0)
	if !ok {
		t.Fatal("first acquire refused")
	}
	if _, ok := acquireBackupArgon2Wait(cfg, emptyBearerReq, backupKDFMemoryKiB, 0); ok {
		release()
		t.Fatal("same session via empty Bearer + cookie acquired a second slot")
	}
	release()
	release, ok = acquireBackupArgon2Wait(cfg, emptyBearerReq, backupKDFMemoryKiB, 0)
	if !ok {
		t.Fatal("acquire after release refused")
	}
	release()
}

// Round 6 M6: a session revoked while the export argon2
// derivation runs must not receive the envelope. The session
// is presented as empty Bearer + cookie (M5 extraction) and a
// control export first proves that presentation is accepted.
func TestBackupExportSessionRevokedDuringArgon(t *testing.T) {
	cfg := strongTestConfig(t)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	exportReq := func() *http.Request {
		req := stepUpReq("GET", "/api/admin/backup", "")
		req.Header.Set("Authorization", "Bearer ")
		req.AddCookie(&http.Cookie{Name: middleware.SecureSessionCookieName, Value: token})
		req.Header.Set(backupPassphraseHeader,
			base64.StdEncoding.EncodeToString([]byte("correct backup passphrase")))
		return req
	}
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, exportReq())
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), backupEnvelopeFormat) {
		t.Fatalf("control encrypted export: got %d (%s)", rec.Code, rec.Body.String())
	}

	realDerive := backupArgon2IDKey
	var once sync.Once
	backupArgon2IDKey = func(password, salt []byte, timeCost, memory uint32, threads uint8, keyLen uint32) []byte {
		once.Do(func() {
			// Revoke every session mid-derivation.
			if _, err := cfg.BumpSessionVersion(); err != nil {
				t.Errorf("bumping session version: %v", err)
			}
		})
		return realDerive(password, salt, timeCost, memory, threads, keyLen)
	}
	defer func() { backupArgon2IDKey = realDerive }()

	rec = httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, exportReq())
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("export with session revoked during argon: got %d (%s), want 401",
			rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), backupEnvelopeFormat) ||
		rec.Header().Get("Content-Disposition") != "" {
		t.Fatal("revoked session received the backup envelope")
	}
}

// backupPassphraseTestEnvelope builds an envelope header with
// the given KDF parameters and a dummy ciphertext, for
// derivation-count tests with a stubbed derivation primitive.
func backupPassphraseTestEnvelope(timeCost, memoryKiB uint32) *backupEnvelope {
	var env backupEnvelope
	env.Format = backupEnvelopeFormat
	env.Version = backupEnvelopeVersion
	env.KDF.Name = "argon2id"
	env.KDF.Time = timeCost
	env.KDF.MemoryKiB = memoryKiB
	env.KDF.Parallelism = 1
	env.KDF.Salt = base64.StdEncoding.EncodeToString(make([]byte, 16))
	env.Cipher.Name = "aes-256-gcm"
	env.Cipher.Nonce = base64.StdEncoding.EncodeToString(make([]byte, 12))
	env.ciphertext = make([]byte, 32)
	env.Ciphertext = base64.StdEncoding.EncodeToString(env.ciphertext)
	return &env
}

// sealBackupPassphraseTestEnvelope seals plaintext under the
// exact passphrase bytes given (no normalization), with cheap
// KDF parameters, like a legacy build would.
func sealBackupPassphraseTestEnvelope(t *testing.T, plaintext []byte, passphrase string) []byte {
	t.Helper()
	env := backupPassphraseTestEnvelope(1, 8<<10)
	key, nonce, err := env.deriveKey(passphrase)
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
	env.Ciphertext = base64.StdEncoding.EncodeToString(
		gcm.Seal(nil, nonce, plaintext, env.aad()))
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Round 6 M7: total derivations per import are capped at two,
// the NFD fallback runs only when it can differ and the
// envelope cost is not already maximal, a cancelled context
// starts no derivation, and the legacy fully-decomposed form
// still opens while the documented mixed-composition form
// does not.
func TestBackupDecryptDerivationCap(t *testing.T) {
	realDerive := backupArgon2IDKey
	var derivations atomic.Int32
	backupArgon2IDKey = func(password, salt []byte, timeCost, memory uint32, threads uint8, keyLen uint32) []byte {
		derivations.Add(1)
		return make([]byte, keyLen)
	}
	defer func() { backupArgon2IDKey = realDerive }()

	cases := []struct {
		name       string
		env        *backupEnvelope
		passphrase string
		want       int32
	}{
		{"wrong decomposable", backupPassphraseTestEnvelope(backupKDFTime, backupKDFMemoryKiB),
			"café wrong passphrase", 2},
		{"wrong plain", backupPassphraseTestEnvelope(backupKDFTime, backupKDFMemoryKiB),
			"plain wrong passphrase", 1},
		{"wrong decomposable maximal cost", backupPassphraseTestEnvelope(10, 256<<10),
			"café wrong passphrase", 1},
	}
	for _, tc := range cases {
		derivations.Store(0)
		if _, err := decryptParsedBackupEnvelope(tc.env, tc.passphrase); !errors.Is(err, errBackupDecryption) {
			t.Errorf("%s: err = %v, want errBackupDecryption", tc.name, err)
		}
		if got := derivations.Load(); got != tc.want {
			t.Errorf("%s: %d derivations, want %d", tc.name, got, tc.want)
		}
	}

	// Already-cancelled context: no derivation at all.
	derivations.Store(0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := decryptParsedBackupEnvelopeContext(ctx,
		backupPassphraseTestEnvelope(backupKDFTime, backupKDFMemoryKiB),
		"café wrong passphrase", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled decrypt err = %v, want context.Canceled", err)
	}
	if got := derivations.Load(); got != 0 {
		t.Fatalf("cancelled decrypt ran %d derivations, want 0", got)
	}

	// Legacy forms with the real (cheap-parameter) derivation.
	backupArgon2IDKey = realDerive
	const nfcPass = "café passphrase über stark"
	decomposed := sealBackupPassphraseTestEnvelope(t, []byte("{}"), norm.NFD.String(nfcPass))
	env, err := parseBackupEnvelopeHeader(decomposed)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := decryptParsedBackupEnvelope(env, nfcPass)
	if err != nil || string(plaintext) != "{}" {
		t.Fatalf("legacy decomposed decrypt: %q, %v", plaintext, err)
	}
	// Mixed composition (first accent decomposed, second
	// composed) is the documented limitation: neither
	// canonical form reproduces it.
	mixed := sealBackupPassphraseTestEnvelope(t, []byte("{}"),
		"cafe\u0301 passphrase \u00fcber stark")
	env, err = parseBackupEnvelopeHeader(mixed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decryptParsedBackupEnvelope(env, nfcPass); !errors.Is(err, errBackupDecryption) {
		t.Fatalf("mixed-composition decrypt err = %v, want errBackupDecryption", err)
	}
}

// Round 6 M7: disconnect during a derivation abandons the
// wait, starts no second form, and the semaphore slot stays
// held until the abandoned work actually finishes (release
// ownership transfers to the background goroutine).
func TestBackupDecryptContextCancelAbandons(t *testing.T) {
	cfg := strongTestConfig(t)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/admin/backup", nil)
	req.AddCookie(&http.Cookie{Name: middleware.SecureSessionCookieName, Value: token})
	release, ok := acquireBackupArgon2Wait(cfg, req, backupKDFMemoryKiB, 0)
	if !ok {
		t.Fatal("acquire refused")
	}

	realDerive := backupArgon2IDKey
	var derivations atomic.Int32
	started := make(chan struct{}, 1)
	unblock := make(chan struct{})
	backupArgon2IDKey = func(password, salt []byte, timeCost, memory uint32, threads uint8, keyLen uint32) []byte {
		derivations.Add(1)
		started <- struct{}{}
		<-unblock
		return make([]byte, keyLen)
	}
	defer func() { backupArgon2IDKey = realDerive }()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-started
		cancel()
	}()
	_, err = decryptParsedBackupEnvelopeContext(ctx,
		backupPassphraseTestEnvelope(backupKDFTime, backupKDFMemoryKiB),
		"café wrong passphrase", release)
	if !errors.Is(err, errBackupDerivationAbandoned) {
		t.Fatalf("disconnect decrypt err = %v, want errBackupDerivationAbandoned", err)
	}
	if got := derivations.Load(); got != 1 {
		t.Fatalf("disconnect ran %d derivations, want 1 (no NFD form after disconnect)", got)
	}
	// The abandoned derivation still holds the session slot.
	if _, ok := acquireBackupArgon2Wait(cfg, req, backupKDFMemoryKiB, 0); ok {
		t.Fatal("session slot freed while abandoned derivation still running")
	}
	close(unblock)
	// Once the work finishes, the background goroutine releases.
	deadline := time.Now().Add(2 * time.Second)
	for {
		release, ok = acquireBackupArgon2Wait(cfg, req, backupKDFMemoryKiB, 0)
		if ok {
			release()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session slot never released after abandoned derivation finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Round 6 M7: importing an envelope with weaker-than-export
// KDF parameters succeeds but warns (response header + JSON
// warnings; the log line is not asserted).
func TestBackupImportWeakKDFWarning(t *testing.T) {
	for _, tc := range []struct {
		timeCost, memoryKiB uint32
		want                bool
	}{
		{backupKDFTime, backupKDFMemoryKiB, false},
		{backupKDFTime - 1, backupKDFMemoryKiB, true},
		{backupKDFTime, backupKDFMemoryKiB / 2, true},
		{10, 256 << 10, false},
	} {
		env := backupPassphraseTestEnvelope(tc.timeCost, tc.memoryKiB)
		if got := env.weakKDFParams(); got != tc.want {
			t.Errorf("weakKDFParams(t=%d,m=%d) = %v, want %v",
				tc.timeCost, tc.memoryKiB, got, tc.want)
		}
	}

	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	const passphrase = "correct backup passphrase"
	envelope := sealBackupPassphraseTestEnvelope(t,
		[]byte(validBackupJSON(t, nil, "")), passphrase)
	req := stepUpReq("POST", "/api/admin/backup", string(envelope))
	req.Header.Set(backupPassphraseHeader,
		base64.StdEncoding.EncodeToString([]byte(passphrase)))
	rec := httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("weak-KDF import: got %d (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get(backupKDFWarningHeader); got != backupKDFWarningValue {
		t.Fatalf("weak-KDF warning header = %q, want %q", got, backupKDFWarningValue)
	}
	if !strings.Contains(rec.Body.String(), "weaker-than-current KDF parameters") {
		t.Fatalf("weak-KDF warning missing from import response: %s", rec.Body.String())
	}
}
