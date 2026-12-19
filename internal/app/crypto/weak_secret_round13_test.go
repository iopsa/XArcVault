package crypto

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

// Round 13 M6: sequences, keyboard walks and dictionary
// constructions have high per-character entropy (many distinct
// characters) yet are trivially guessable; WeakSecretKey must
// catch them without condemning generated keys.
func TestWeakSecretKeyPatterns(t *testing.T) {
	weak := []string{
		"abcdefghijklmnopqrstuvwxyz0123456789",    // alphabet + digits
		"zyxwvutsrqponmlkjihgfedcba9876543210",    // reverse
		"0123456789abcdefghijklmnopqrstuvwxyz",    // digits first
		"abcd-efgh-ijkl-mnop-qrst-uvwx-yz12-3456", // separated sequence
		"acegikmoqsuwy13579bdfhjlnprtvxz02468",    // step-2 sequence
		"qwertyuiopasdfghjklzxcvbnm123456",        // keyboard rows
		"poiuytrewq1234567890lkjhgfdsamnbvcxz",    // rows reversed
		"1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol",      // keyboard columns
		"!QAZ@WSX#EDC$RFV%TGB^YHN&UJM*IK<OL>",     // shifted columns
		"correcthorsebatterystaplecorrecthorse",   // dictionary construction
		"PasswordDragonMonkeySunshine123456",      // dictionary + digits
		"p@ssw0rd-dr@g0n-m0nk3y-sunsh1n3-1234",    // leet dictionary
		"januaryfebruarymarchaprilmayjunejuly",    // month sequence (dictionary)
		strings.Repeat("Xk9!mQ2#zP7&vR4$", 30),    // long periodic (>256 chars)
		strings.Repeat("correcthorse", 40),        // long periodic dictionary
	}
	for _, key := range weak {
		if !WeakSecretKey(key) {
			t.Errorf("WeakSecretKey(%q) = false, want true", key)
		}
	}
	strong := []string{
		"3f9a1c7e52b84d06a1f3c95e207b4d689a2f51c3e8076b49d1a5f3c6e9027b48", // minted hex
		"9f2c41aa07b3d5e618f04a2b7c91d3e5f6081a4b2c3d4e5f60718293a4b5c6d7",
		"Xk9!mQ2#zP7&vR4$tY8*wN3@bH6^jF1%gD5", // random mixed
		"correct-Xk9!mQ2#zP7&vR4$tY8*wN3@bH6", // one dictionary word + random
		"Tr7!qZ9#mK2$xW8&vN4*pL6@hJ3%fD1^sG5",
	}
	for _, key := range strong {
		if WeakSecretKey(key) {
			t.Errorf("WeakSecretKey(%q) = true, want false", key)
		}
	}
}

// The encryption-key warning is per distinct weak key: a second
// weak key (rotation, or token key behind secret_key) warns too.
func TestNewSecretAEADWarnsPerWeakKey(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	weakA := "abcdefghijklmnopqrstuvwxyz0123456789"
	weakB := "qwertyuiopasdfghjklzxcvbnm123456"
	for _, key := range []string{weakA, weakA, weakB, weakB} {
		if _, err := NewSecretAEAD(key); err != nil {
			t.Fatalf("NewSecretAEAD(weak) err = %v, want warn-not-refuse", err)
		}
	}
	if n := strings.Count(buf.String(), "secret encryption key looks"); n != 2 {
		t.Fatalf("warnings = %d, want 2 (one per distinct weak key); log: %s", n, buf.String())
	}
}

func BenchmarkWeakSecretKeyGenerated(b *testing.B) {
	key := "3f9a1c7e52b84d06a1f3c95e207b4d689a2f51c3e8076b49d1a5f3c6e9027b48"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if WeakSecretKey(key) {
			b.Fatal("generated key judged weak")
		}
	}
}
