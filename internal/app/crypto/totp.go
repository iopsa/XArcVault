package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// TOTP two-factor codes (RFC 6238, SHA-1, 30s step, 6 digits) — the profile
// every authenticator app supports. Standard library only.

const (
	totpPeriod = 30
	totpDigits = 6
	// minTOTPSecretBytes is the weakest stored secret VerifyTOTPCounter
	// accepts: 128 bits, the enrollment floor (handlers reject
	// client-supplied secrets below it; generated secrets are 160
	// bits). A stored secret below it — empty, hand-edited, or
	// imported from a weaker system — must fail closed at verify
	// time too, or a known/guessable HMAC key (empty included)
	// would satisfy the second factor for anyone who computes it.
	minTOTPSecretBytes = 16
	// maxTOTPSecretBytes is the largest secret enrollment
	// accepts (handlers reject client-supplied secrets above
	// it); verification and decoding enforce the same ceiling
	// so a hand-edited/imported oversized secret cannot make
	// every verify HMAC an unbounded client-supplied key.
	maxTOTPSecretBytes = 64
	// maxTOTPSecretEncodedChars is the base32 length of a
	// maxTOTPSecretBytes secret with padding (64 bytes = 103
	// data chars, padded to a multiple of 8).
	maxTOTPSecretEncodedChars = 104
)

// GenerateTOTPSecret returns a fresh 160-bit secret, base32-encoded without
// padding (the form authenticator apps accept for manual entry).
func GenerateTOTPSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return strings.TrimRight(base32.StdEncoding.EncodeToString(b), "="), nil
}

// decodeTOTPSecret decodes a base32 secret, refusing anything
// over the enrollment ceiling before allocating or hashing it:
// the scan stops at the (maxTOTPSecretEncodedChars+1)-th
// non-space character, so a ~100KB supplied secret is rejected
// after ~100 bytes instead of being normalized, decoded and
// HMACed whole on every verify. No floor here: TOTPCode is a
// pure computation and weak-secret tests/diagnostics use it;
// the 16-byte floor lives in VerifyTOTPCounter.
func decodeTOTPSecret(secret string) ([]byte, error) {
	trimmed := strings.TrimSpace(secret)
	var b strings.Builder
	b.Grow(maxTOTPSecretEncodedChars)
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c == ' ' {
			continue
		}
		if b.Len() >= maxTOTPSecretEncodedChars {
			return nil, fmt.Errorf("TOTP secret is too long (over %d decoded bytes)", maxTOTPSecretBytes)
		}
		if 'a' <= c && c <= 'z' {
			c -= 'a' - 'A'
		}
		b.WriteByte(c)
	}
	s := b.String()
	if pad := len(s) % 8; pad != 0 {
		s += strings.Repeat("=", 8-pad)
	}
	key, err := base32.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(key) > maxTOTPSecretBytes {
		return nil, fmt.Errorf("TOTP secret is too long (%d decoded bytes, maximum %d)", len(key), maxTOTPSecretBytes)
	}
	return key, nil
}

// TOTPCode computes the code for the time step containing t. It is
// a pure computation and imposes no secret-strength floor (callers
// use it to show/test codes); the floor lives in VerifyTOTPCounter,
// the authentication decision.
func TOTPCode(secret string, t time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", fmt.Errorf("invalid TOTP secret: %w", err)
	}
	return totpCode(key, t), nil
}

func totpCode(key []byte, t time.Time) string {
	counter := uint64(t.Unix() / totpPeriod)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	return fmt.Sprintf("%0*d", totpDigits, value%1000000)
}

// VerifyTOTP accepts the current step's code plus one step either side, to
// tolerate small clock drift between server and authenticator.
func VerifyTOTP(secret, code string, t time.Time) bool {
	_, ok := VerifyTOTPCounter(secret, code, t)
	return ok
}

// VerifyTOTPCounter is VerifyTOTP plus the matched time-step counter, so
// callers can persist it and reject replays of the same (or an older) code.
// A stored secret decoding to fewer than minTOTPSecretBytes (or
// more than maxTOTPSecretBytes) never verifies, even for its
// mathematically correct code (see the constants): enrollment
// enforces the same bounds, so only a hand-edited/imported
// out-of-range secret is affected, and it fails closed until
// re-enrolled (set-password --clear-totp is the recovery).
func VerifyTOTPCounter(secret, code string, t time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return 0, false
	}
	key, err := decodeTOTPSecret(secret)
	if err != nil || len(key) < minTOTPSecretBytes || len(key) > maxTOTPSecretBytes {
		return 0, false
	}
	for _, drift := range []int64{-1, 0, 1} {
		at := t.Add(time.Duration(drift*totpPeriod) * time.Second)
		want := totpCode(key, at)
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return at.Unix() / totpPeriod, true
		}
	}
	return 0, false
}

// TOTPSecretBytes returns the decoded length of a base32 TOTP secret, so
// enrollment can reject weak client-supplied secrets.
func TOTPSecretBytes(secret string) (int, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return 0, err
	}
	return len(key), nil
}
