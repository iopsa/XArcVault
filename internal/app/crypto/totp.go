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

func decodeTOTPSecret(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	if pad := len(s) % 8; pad != 0 {
		s += strings.Repeat("=", 8-pad)
	}
	return base32.StdEncoding.DecodeString(s)
}

// TOTPCode computes the code for the time step containing t.
func TOTPCode(secret string, t time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", fmt.Errorf("invalid TOTP secret: %w", err)
	}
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
	return fmt.Sprintf("%0*d", totpDigits, value%1000000), nil
}

// VerifyTOTP accepts the current step's code plus one step either side, to
// tolerate small clock drift between server and authenticator.
func VerifyTOTP(secret, code string, t time.Time) bool {
	_, ok := VerifyTOTPCounter(secret, code, t)
	return ok
}

// VerifyTOTPCounter is VerifyTOTP plus the matched time-step counter, so
// callers can persist it and reject replays of the same (or an older) code.
func VerifyTOTPCounter(secret, code string, t time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return 0, false
	}
	for _, drift := range []int64{-1, 0, 1} {
		at := t.Add(time.Duration(drift*totpPeriod) * time.Second)
		want, err := TOTPCode(secret, at)
		if err != nil {
			return 0, false
		}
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
