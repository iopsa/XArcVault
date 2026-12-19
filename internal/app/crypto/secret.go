package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"strings"
	"sync"
)

// EncPrefix marks a stored secret as encrypted with the legacy v1
// format (AES-256-GCM, no AAD). It is kept for recognising existing
// ciphertexts; new writes use EncPrefixV2. Callers checking "is this
// stored value encrypted?" must use IsEncryptedSecret, not a prefix
// check against EncPrefix alone, or v2 values read as plaintext.
const EncPrefix = "enc:v1:"

// EncPrefixV2 marks the current format: AES-256-GCM with additional
// authenticated data binding the ciphertext to this application and,
// when the caller supplies one via EncryptSecretAAD, to the specific
// field it belongs in — a ciphertext copied into another field (or
// another app sharing the key) fails to open instead of silently
// decrypting. Values without either prefix are legacy plaintext and
// are read as-is, then re-encrypted on the next write so an existing
// store migrates itself in place.
const EncPrefixV2 = "enc:v2:"

// secretAADPrefix domain-separates the v2 AAD; the caller's field
// binding (possibly empty) is appended after it.
const secretAADPrefix = "xarcvault:secret:v2:"

func secretAAD(binding string) []byte {
	return []byte(secretAADPrefix + binding)
}

// IsEncryptedSecret reports whether a stored value carries an
// encryption version prefix (v1, v2, or a future enc:vN: this build
// cannot open). Unknown versions count as encrypted so callers never
// treat them as plaintext; DecryptSecret rejects them explicitly.
func IsEncryptedSecret(stored string) bool {
	_, ok := secretVersion(stored)
	return ok
}

// secretVersion extracts N from an "enc:vN:" prefix. Any N —
// including values far beyond the versions this build knows
// (enc:v1000:, enc:v99999999999999999999:) — counts as encrypted:
// an unknown future version must be an explicit decrypt error,
// never silently read as legacy plaintext. N saturates instead of
// overflowing; the exact value only matters for the error message
// and for distinguishing v1/v2 from everything else.
func secretVersion(stored string) (int, bool) {
	rest, ok := strings.CutPrefix(stored, "enc:v")
	if !ok {
		return 0, false
	}
	i := strings.IndexByte(rest, ':')
	if i <= 0 {
		return 0, false
	}
	n := 0
	for _, c := range rest[:i] {
		if c < '0' || c > '9' {
			return 0, false
		}
		if n <= 999999 {
			n = n*10 + int(c-'0')
		}
	}
	return n, true
}

// NewSecretAEAD builds the AEAD used for secrets at rest. The key is
// derived from the persisted token_encryption_key (falling back to
// secret_key), so a fresh install and an upgraded one both work
// without extra configuration.
//
// Derivation is a single SHA-256, which is only sound for a
// high-entropy (generated) key: a human-chosen or short key is
// brute-forceable offline against any leaked ciphertext. Such keys
// are still accepted (rejecting them would lock an existing install
// out of its own store) but warned about once per process; see
// WeakSecretKey.
func NewSecretAEAD(key string) (cipher.AEAD, error) {
	if key == "" {
		return nil, errors.New("encryption key is not configured")
	}
	if WeakSecretKey(key) {
		weakKeyWarnOnce.Do(func() {
			log.Printf("WARNING: the secret encryption key looks short or low-entropy (human-chosen keys are brute-forceable against leaked ciphertexts); use a generated key of at least 32 random characters. Existing secrets remain readable; rotating the key makes stored secrets undecryptable until re-entered.")
		})
	}
	sum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

var weakKeyWarnOnce sync.Once

// WeakSecretKey reports whether key looks human-chosen or short:
// under 32 characters, a known placeholder, or under ~128 bits of
// estimated entropy (per-character Shannon entropy of the key
// itself times its length). Generated keys pass easily — the
// minted secret_key/token_encryption_key are 64 hex characters
// (32 random bytes, ~256 estimated bits) — while passphrases and
// repeated-character strings do not. An exactly periodic key
// ("passwordpassword…") is judged by one period: the per-character
// estimator would otherwise credit every repetition with fresh
// entropy it does not have.
func WeakSecretKey(key string) bool {
	if len(key) < 32 {
		return true
	}
	// Known placeholders / change-me spellings are public values
	// however long they are; a generated key never contains them.
	if lower := strings.ToLower(key); strings.Contains(lower, "change_me") ||
		strings.Contains(lower, "change-me") ||
		strings.Contains(lower, "changeme") {
		return true
	}
	if estimatedEntropyBits(key) < 128 {
		return true
	}
	if period := smallestPeriod(key); period > 0 {
		return estimatedEntropyBits(key[:period]) < 128
	}
	return false
}

// estimatedEntropyBits is per-character Shannon entropy times length.
func estimatedEntropyBits(s string) float64 {
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	entropyPerChar := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(len(s))
		entropyPerChar -= p * math.Log2(p)
	}
	return entropyPerChar * float64(len(s))
}

// smallestPeriod returns the smallest p <= len(key)/2 such that key
// is repetitions of key[:p] (the last repetition may be partial),
// or 0. Bounded to keys up to 256 chars — generated keys are 64 —
// so the O(n^2) scan stays trivial on the per-verify path; a
// longer key's entropy estimate already had to pass.
func smallestPeriod(key string) int {
	if len(key) > 256 {
		return 0
	}
	for p := 1; p*2 <= len(key); p++ {
		periodic := true
		for i := p; i < len(key); i++ {
			if key[i] != key[i-p] {
				periodic = false
				break
			}
		}
		if periodic {
			return p
		}
	}
	return 0
}

// weakSigningKeyWarned holds hashes of weak signing keys already
// warned about, so the warning fires once per distinct weak key per
// process instead of on every sign/verify (or never again after a
// rotation to a different weak key).
var weakSigningKeyWarned sync.Map // [32]byte -> struct{}

// WarnIfWeakSigningKey logs a once-per-key warning when the session
// signing key (secret_key) looks weak by WeakSecretKey. Config
// already refuses a secret_key under 32 characters at startup, but
// a long human-chosen one ("passwordpassword…", a placeholder
// variant) passed silently and is brute-forceable offline against
// any captured session JWT. Like NewSecretAEAD's weak-key warning
// this does not reject the key — refusing to verify would lock an
// existing install out of its own panel with no in-band recovery —
// it makes the weakness visible in the log with the remedy. A hard
// startup refusal belongs in config, alongside the existing
// short-key refusal.
func WarnIfWeakSigningKey(secret string) {
	if !WeakSecretKey(secret) {
		return
	}
	sum := sha256.Sum256([]byte(secret))
	if _, loaded := weakSigningKeyWarned.LoadOrStore(sum, struct{}{}); loaded {
		return
	}
	log.Printf("WARNING: secret_key looks short or low-entropy (a human-chosen session signing key is brute-forceable against a captured session token); replace secret_key in the config with a generated value of at least 32 random characters (64 hex characters, as minted on fresh installs) and restart. Rotating secret_key revokes all existing sessions. Existing sessions remain valid until then.")
}

// EncryptSecret seals one secret in the v2 format with the default
// (application-level) AAD binding. Empty values stay empty so absent
// secrets do not gain a ciphertext.
func EncryptSecret(aead cipher.AEAD, plain string) (string, error) {
	return EncryptSecretAAD(aead, plain, "")
}

// EncryptSecretBound is the preferred name for EncryptSecretAAD:
// seal plain bound to the field it belongs in (binding, e.g.
// "config:client_secret", "drive:<email>:refresh_token"). Open it
// with DecryptSecretBound and the same binding.
func EncryptSecretBound(aead cipher.AEAD, plain, binding string) (string, error) {
	return EncryptSecretAAD(aead, plain, binding)
}

// EncryptSecretAAD seals one secret in the v2 format, binding it to
// binding (e.g. "config:client_secret", "drive:<email>:refresh_token").
// DecryptSecretAAD must be given the same binding to open it; the
// plain DecryptSecret only opens values sealed with the empty
// binding. Callers that know which field a secret belongs in should
// pass it, so ciphertexts cannot be transplanted between fields.
func EncryptSecretAAD(aead cipher.AEAD, plain, binding string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plain), secretAAD(binding))
	return EncPrefixV2 + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret opens one stored secret sealed with the empty AAD
// binding (or a legacy v1/plaintext value).
func DecryptSecret(aead cipher.AEAD, stored string) (string, error) {
	return DecryptSecretAAD(aead, stored, "")
}

var legacyPlaintextWarnOnce sync.Once

// DecryptSecretBound opens one stored secret for the field named
// by binding, migrating legacy forms transparently:
//
//   - v2 sealed with this binding: opens (the current form).
//   - v2 sealed with the empty binding (written before field
//     binding existed): opens via the unbound fallback, so an
//     existing store keeps working; the caller re-seals bound on
//     its next write.
//   - v1 (no AAD) and legacy plaintext: open as before, likewise
//     re-sealed on the next write.
//
// The fallback does not weaken transplant resistance for bound
// values: a ciphertext sealed for field A opened as field B fails
// both the B-binding attempt and the empty-binding fallback (its
// AAD is neither), so it is rejected. Only genuinely unbound
// legacy values — which carry no field claim at all — are
// accepted under any binding, and only until they are re-sealed.
func DecryptSecretBound(aead cipher.AEAD, stored, binding string) (string, error) {
	plain, err := DecryptSecretAAD(aead, stored, binding)
	if err == nil || binding == "" {
		return plain, err
	}
	// Bound attempt failed: try the legacy unbound (v2
	// empty-binding) form before giving up. v1/plaintext already
	// succeeded above regardless of binding, and unknown versions
	// fail identically on both attempts.
	if legacy, lerr := DecryptSecretAAD(aead, stored, ""); lerr == nil {
		return legacy, nil
	}
	return "", err
}

// SecretNeedsReseal reports whether a stored value is not in the
// current bound v2 form for binding: legacy plaintext, v1, a v2
// value sealed with the empty (or another) binding, or an unknown
// version. Callers that have just decrypted a value successfully
// (DecryptSecretBound) use it to decide whether to proactively
// re-seal on load/persist instead of waiting for an unrelated
// write. An empty stored value needs nothing.
func SecretNeedsReseal(aead cipher.AEAD, stored, binding string) bool {
	if stored == "" {
		return false
	}
	version, encrypted := secretVersion(stored)
	if !encrypted || version != 2 {
		return true
	}
	// v2: current only if it opens under exactly this binding
	// (DecryptSecretAAD is strict — no unbound fallback).
	_, err := DecryptSecretAAD(aead, stored, binding)
	return err != nil
}

// DecryptSecretAAD opens one stored secret strictly: v2 values
// must carry the same binding they were sealed with (no fallback
// to the empty binding — see DecryptSecretBound for the migrating
// variant); v1 values (no AAD) open regardless of binding so
// existing stores keep working and migrate to v2 on the next
// write. Legacy plaintext is returned as-is, with a
// once-per-process warning: a plaintext secret at rest should be
// visible in the logs, not silent. Unknown enc:vN: versions are
// an explicit error, never plaintext.
func DecryptSecretAAD(aead cipher.AEAD, stored, binding string) (string, error) {
	if stored == "" {
		return "", nil
	}
	version, encrypted := secretVersion(stored)
	if !encrypted {
		legacyPlaintextWarnOnce.Do(func() {
			log.Printf("WARNING: a stored secret is legacy plaintext (no enc: prefix); it will be re-encrypted on the next write. Check the config/credentials files are not exposed.")
		})
		return stored, nil
	}
	var aad []byte
	switch version {
	case 1:
		aad = nil
	case 2:
		aad = secretAAD(binding)
	default:
		return "", fmt.Errorf("versi rahasia terenkripsi tidak didukung: enc:v%d", version)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, fmt.Sprintf("enc:v%d:", version)))
	if err != nil {
		return "", fmt.Errorf("gagal decode rahasia terenkripsi: %w", err)
	}
	ns := aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("rahasia terenkripsi terlalu pendek")
	}
	plain, err := aead.Open(nil, raw[:ns], raw[ns:], aad)
	if err != nil {
		return "", fmt.Errorf("gagal mendekripsi rahasia: %w", err)
	}
	return string(plain), nil
}
