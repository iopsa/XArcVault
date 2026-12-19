package crypto

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// Round 14: separator keyboard columns, step-3 sequences and
// interleaved sequences bypassed WeakSecretKey.
func TestWeakSecretKeyRound14Patterns(t *testing.T) {
	weak := []string{
		"adgjmpsvybehknqtwzcfiloruxadgjmpsvyb",    // step-3 letters
		"byvspmjgdaxurolifczwtqnkhebyvspmjgda",    // step-3 descending
		"a-d-g-j-m-p-s-v-y-b-e-h-k-n-q-t-w-z-c-f", // step-3 with separators
		"14703692581470369258147036925814703692",  // step-3 digits
		"1-q-a-z-2-w-s-x-3-e-d-c-4-r-f-v-5-t-g-b", // keyboard columns, dashes
		"1_q_a_z_2_w_s_x_3_e_d_c_4_r_f_v_5_t_g_b", // keyboard columns, underscores
		"1 q a z 2 w s x 3 e d c 4 r f v 5 t g b", // keyboard columns, spaces
		"1.q.a.z.2.w.s.x.3.e.d.c.4.r.f.v.5.t.g.b", // keyboard columns, dots
		"axb9ckd2emf7gqh4izj8kwl3mnn6opp5",        // interleaved a..p + filler
		"xa9bkc2dme7fqg4hzi8jwk3lnm6npo5p",        // interleaved, sequence on odd parity
		"a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8",    // two woven sequences
	}
	for _, key := range weak {
		if !WeakSecretKey(key) {
			t.Errorf("WeakSecretKey(%q) = false, want true", key)
		}
	}
}

// The strengthened patterns must not condemn generated keys:
// deterministic random sample of minted-shape keys (64 hex) and
// base64 keys, zero false positives.
func TestWeakSecretKeyRound14NoFalsePositives(t *testing.T) {
	rng := rand.New(rand.NewPCG(14, 20261219))
	for i := 0; i < 10000; i++ {
		b := make([]byte, 32)
		for j := range b {
			b[j] = byte(rng.Uint64())
		}
		if key := hex.EncodeToString(b); WeakSecretKey(key) {
			t.Fatalf("random 64-hex key %q judged weak (sample %d)", key, i)
		}
	}
	for i := 0; i < 2500; i++ {
		b := make([]byte, 32)
		for j := range b {
			b[j] = byte(rng.Uint64())
		}
		if key := base64.StdEncoding.EncodeToString(b); WeakSecretKey(key) {
			t.Fatalf("random base64 key %q judged weak (sample %d)", key, i)
		}
		if key := base64.RawURLEncoding.EncodeToString(b); WeakSecretKey(key) {
			t.Fatalf("random base64url key %q judged weak (sample %d)", key, i)
		}
	}
}

// Round 14: verify/decode cap the decoded secret at the
// enrollment ceiling (64 bytes); an oversized client-supplied
// secret is rejected without being decoded/HMACed whole.
func TestTOTPSecretCapRound14(t *testing.T) {
	at := time.Unix(1234567890, 0)
	encode := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i*7 + 1)
		}
		return strings.TrimRight(base32.StdEncoding.EncodeToString(b), "=")
	}
	// Boundaries of the enrollment range still verify.
	for _, n := range []int{16, 20, 64} {
		secret := encode(n)
		code, err := TOTPCode(secret, at)
		if err != nil {
			t.Fatalf("TOTPCode(%d bytes): %v", n, err)
		}
		if !VerifyTOTP(secret, code, at) {
			t.Errorf("%d-byte secret rejected at verify", n)
		}
		if got, err := TOTPSecretBytes(secret); err != nil || got != n {
			t.Errorf("TOTPSecretBytes(%d bytes) = %d, %v", n, got, err)
		}
	}
	// Just over the ceiling: decode, code and verify all refuse.
	for _, n := range []int{65, 100} {
		secret := encode(n)
		if _, err := TOTPSecretBytes(secret); err == nil {
			t.Errorf("TOTPSecretBytes(%d bytes) accepted", n)
		}
		if _, err := TOTPCode(secret, at); err == nil {
			t.Errorf("TOTPCode(%d bytes) accepted", n)
		}
		if VerifyTOTP(secret, "000000", at) {
			t.Errorf("%d-byte secret verified", n)
		}
	}
	// A ~100KB supplied secret is refused by every entry point.
	huge := strings.Repeat("A", 100_000)
	if _, err := TOTPSecretBytes(huge); err == nil {
		t.Error("TOTPSecretBytes(100KB) accepted")
	}
	if _, err := TOTPCode(huge, at); err == nil {
		t.Error("TOTPCode(100KB) accepted")
	}
	if _, ok := VerifyTOTPCounter(huge, "000000", at); ok {
		t.Error("100KB secret verified")
	}
	// Legit spellings are unaffected: lowercase and space-grouped.
	secret := encode(20)
	code, err := TOTPCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	grouped := strings.ToLower(secret[:4] + " " + secret[4:8] + " " + secret[8:])
	if !VerifyTOTP(grouped, code, at) {
		t.Error("lowercase space-grouped secret rejected")
	}
	if !VerifyTOTP("  "+secret+"  ", code, at) {
		t.Error("whitespace-padded secret rejected")
	}
}
