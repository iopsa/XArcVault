package crypto

import (
	"testing"
	"time"
)

// RFC 4226/6238 test secret: ASCII "12345678901234567890".
const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func TestTOTPCodeVectors(t *testing.T) {
	// RFC 6238 Appendix B (SHA-1, 8 digits) truncated to 6.
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},          // 94287082
		{1111111109, "081804"},  // 07081804
		{1111111111, "050471"},  // 14050471
		{1234567890, "005924"},  // 89005924
		{2000000000, "279037"},  // 69279037
		{20000000000, "353130"}, // 65353130
	}
	for _, c := range cases {
		got, err := TOTPCode(rfcSecret, time.Unix(c.unix, 0))
		if err != nil {
			t.Fatalf("T=%d: %v", c.unix, err)
		}
		if got != c.want {
			t.Errorf("T=%d: got %s, want %s", c.unix, got, c.want)
		}
	}
}

func TestVerifyTOTPWindow(t *testing.T) {
	at := time.Unix(59, 0) // step 1, code 287082
	if !VerifyTOTP(rfcSecret, "287082", at) {
		t.Error("current-step code rejected")
	}
	if !VerifyTOTP(rfcSecret, "287082", at.Add(30*time.Second)) {
		t.Error("previous-step code rejected (drift window)")
	}
	if !VerifyTOTP(rfcSecret, "287082", at.Add(-30*time.Second)) {
		t.Error("next-step code rejected (drift window)")
	}
	if VerifyTOTP(rfcSecret, "287082", at.Add(90*time.Second)) {
		t.Error("stale code accepted outside window")
	}
	if VerifyTOTP(rfcSecret, "000000", at) {
		t.Error("wrong code accepted")
	}
	if VerifyTOTP(rfcSecret, "28708", at) {
		t.Error("short code accepted")
	}
	if VerifyTOTP("not!base32", "287082", at) {
		t.Error("invalid secret accepted")
	}
}

func TestGenerateTOTPSecret(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) != 32 {
		t.Fatalf("secret length %d, want 32 base32 chars", len(secret))
	}
	code, err := TOTPCode(secret, time.Now())
	if err != nil || len(code) != 6 {
		t.Fatalf("generated secret unusable: code=%q err=%v", code, err)
	}
	other, _ := GenerateTOTPSecret()
	if other == secret {
		t.Fatal("two generated secrets are identical")
	}
}
