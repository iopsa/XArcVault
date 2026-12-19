package crypto

import (
	"bytes"
	"encoding/base32"
	"log"
	"strings"
	"testing"
	"time"
)

// Verify must reject empty/weak stored secrets even for the
// mathematically correct code: enrollment enforces >=16 decoded
// bytes, and a hand-edited/imported weaker secret must fail closed
// instead of letting anyone who can guess the HMAC key (empty
// included) satisfy the second factor.
func TestVerifyTOTPRejectsWeakStoredSecret(t *testing.T) {
	at := time.Unix(1234567890, 0)
	encode := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i + 1)
		}
		return strings.TrimRight(base32.StdEncoding.EncodeToString(b), "=")
	}
	for _, secret := range []string{"", "   ", encode(1), encode(10), encode(15)} {
		code, err := TOTPCode(secret, at)
		if err != nil {
			t.Fatalf("TOTPCode(%q): %v", secret, err)
		}
		if VerifyTOTP(secret, code, at) {
			t.Errorf("weak secret %q verified with its correct code", secret)
		}
		if _, ok := VerifyTOTPCounter(secret, code, at); ok {
			t.Errorf("weak secret %q verified (counter form)", secret)
		}
	}
	// At/above the enrollment floor verification works as before.
	for _, secret := range []string{encode(16), encode(20), rfcSecret} {
		code, err := TOTPCode(secret, at)
		if err != nil {
			t.Fatal(err)
		}
		if !VerifyTOTP(secret, code, at) {
			t.Errorf("secret %q (%d bytes) rejected", secret, mustBytes(t, secret))
		}
	}
}

func mustBytes(t *testing.T, secret string) int {
	t.Helper()
	n, err := TOTPSecretBytes(secret)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestWeakSecretKeyPlaceholdersAndGenerated(t *testing.T) {
	weak := []string{
		"SUPER_SECRET_SECURITY_KEY_CHANGE_ME",
		"please-change-me-0123456789abcdef0123456789",
		"ChangeMeChangeMeChangeMeChangeMe12",
		strings.Repeat("password", 8),
	}
	for _, key := range weak {
		if !WeakSecretKey(key) {
			t.Errorf("WeakSecretKey(%q) = false, want true", key)
		}
	}
	// Minted keys are 64 hex chars (32 random bytes); they must
	// never read as weak.
	strong := []string{
		"3f9a1c7e52b84d06a1f3c95e207b4d689a2f51c3e8076b49d1a5f3c6e9027b48",
		"9f2c41aa07b3d5e618f04a2b7c91d3e5f6081a4b2c3d4e5f60718293a4b5c6d7",
	}
	for _, key := range strong {
		if WeakSecretKey(key) {
			t.Errorf("WeakSecretKey(%q) = true, want false", key)
		}
	}
}

// The signing-key warning fires once per distinct weak key, never
// for a generated-strength key, and signing/verifying with a weak
// key still works (warn, don't lock the install out).
func TestWarnIfWeakSigningKeyOnce(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	weak := strings.Repeat("hunter2-", 8)
	WarnIfWeakSigningKey(weak)
	WarnIfWeakSigningKey(weak)
	WarnIfWeakSigningKey("3f9a1c7e52b84d06a1f3c95e207b4d689a2f51c3e8076b49d1a5f3c6e9027b48")
	if n := strings.Count(buf.String(), "secret_key looks"); n != 1 {
		t.Fatalf("warnings = %d, want 1; log: %s", n, buf.String())
	}
	token, err := SignAdmin(weak, time.Minute, 0)
	if err != nil {
		t.Fatalf("sign with weak key: %v", err)
	}
	if _, err := Verify(weak, token); err != nil {
		t.Fatalf("verify with weak key: %v", err)
	}
	if n := strings.Count(buf.String(), "secret_key looks"); n != 1 {
		t.Fatalf("warnings after sign/verify = %d, want still 1", n)
	}
}
