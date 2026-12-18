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

// secretVersion extracts N from an "enc:vN:" prefix.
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
		n = n*10 + int(c-'0')
		if n > 999 {
			return 0, false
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
// under 32 characters, or under ~128 bits of estimated entropy
// (per-character Shannon entropy of the key itself times its
// length). Generated hex/base64 keys of 32+ characters pass easily;
// passphrases and repeated-character strings do not.
func WeakSecretKey(key string) bool {
	if len(key) < 32 {
		return true
	}
	var counts [256]int
	for i := 0; i < len(key); i++ {
		counts[key[i]]++
	}
	entropyPerChar := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(len(key))
		entropyPerChar -= p * math.Log2(p)
	}
	return entropyPerChar*float64(len(key)) < 128
}

// EncryptSecret seals one secret in the v2 format with the default
// (application-level) AAD binding. Empty values stay empty so absent
// secrets do not gain a ciphertext.
func EncryptSecret(aead cipher.AEAD, plain string) (string, error) {
	return EncryptSecretAAD(aead, plain, "")
}

// EncryptSecretAAD seals one secret in the v2 format, binding it to
// binding (e.g. "config:secret_key", "drive:<email>:refresh_token").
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

// DecryptSecretAAD opens one stored secret. v2 values must carry the
// same binding they were sealed with; v1 values (no AAD) open
// regardless of binding so existing stores keep working and migrate
// to v2 on the next write. Legacy plaintext is returned as-is, with
// a once-per-process warning: a plaintext secret at rest should be
// visible in the logs, not silent.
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
