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
	"strings"
)

// EncPrefix marks a stored secret as encrypted (AES-256-GCM). Values without
// the prefix are legacy plaintext and are read as-is, then re-encrypted on the
// next write so an existing store migrates itself in place.
const EncPrefix = "enc:v1:"

// NewSecretAEAD builds the AEAD used for secrets at rest. The key is derived
// from the persisted token_encryption_key (falling back to secret_key), so a
// fresh install and an upgraded one both work without extra configuration.
func NewSecretAEAD(key string) (cipher.AEAD, error) {
	if key == "" {
		return nil, errors.New("kunci enkripsi belum dikonfigurasi")
	}
	sum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EncryptSecret seals one secret. Empty values stay empty so absent secrets do
// not gain a ciphertext.
func EncryptSecret(aead cipher.AEAD, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plain), nil)
	return EncPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret opens one stored secret. Legacy plaintext is returned as-is.
func DecryptSecret(aead cipher.AEAD, stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !strings.HasPrefix(stored, EncPrefix) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, EncPrefix))
	if err != nil {
		return "", fmt.Errorf("gagal decode rahasia terenkripsi: %w", err)
	}
	ns := aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("rahasia terenkripsi terlalu pendek")
	}
	plain, err := aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", fmt.Errorf("gagal mendekripsi rahasia: %w", err)
	}
	return string(plain), nil
}
