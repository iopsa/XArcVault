package drive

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

// encPrefix marks a stored secret as encrypted (AES-256-GCM). Values without
// the prefix are legacy plaintext and are read as-is, then re-encrypted on the
// next write so an existing store migrates itself in place.
const encPrefix = "enc:v1:"

// tokenAEAD builds the AEAD used for token secrets. The key is derived from
// the persisted token_encryption_key (falling back to secret_key), so a fresh
// install and an upgraded one both work without extra configuration.
func (p *Pool) tokenAEAD() (cipher.AEAD, error) {
	key := p.cfg.TokenKey()
	if key == "" {
		key = p.cfg.SecretKey()
	}
	if key == "" {
		return nil, errors.New("kunci enkripsi token belum dikonfigurasi")
	}
	sum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// encryptSecret seals one secret. Empty values stay empty so absent tokens do
// not gain a ciphertext.
func encryptSecret(aead cipher.AEAD, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plain), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// decryptSecret opens one stored secret. Legacy plaintext is returned as-is.
func decryptSecret(aead cipher.AEAD, stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !strings.HasPrefix(stored, encPrefix) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, encPrefix))
	if err != nil {
		return "", fmt.Errorf("gagal decode token terenkripsi: %w", err)
	}
	ns := aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("token terenkripsi terlalu pendek")
	}
	plain, err := aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", fmt.Errorf("gagal mendekripsi token: %w", err)
	}
	return string(plain), nil
}

// encryptRecord seals every secret field of one token record.
func encryptRecord(aead cipher.AEAD, rec TokenRecord) (TokenRecord, error) {
	var err error
	if rec.Token, err = encryptSecret(aead, rec.Token); err != nil {
		return rec, err
	}
	if rec.RefreshToken, err = encryptSecret(aead, rec.RefreshToken); err != nil {
		return rec, err
	}
	if rec.ClientSecret, err = encryptSecret(aead, rec.ClientSecret); err != nil {
		return rec, err
	}
	return rec, nil
}

// decryptRecord opens every secret field of one token record.
func decryptRecord(aead cipher.AEAD, rec TokenRecord) (TokenRecord, error) {
	var err error
	if rec.Token, err = decryptSecret(aead, rec.Token); err != nil {
		return rec, err
	}
	if rec.RefreshToken, err = decryptSecret(aead, rec.RefreshToken); err != nil {
		return rec, err
	}
	if rec.ClientSecret, err = decryptSecret(aead, rec.ClientSecret); err != nil {
		return rec, err
	}
	return rec, nil
}
