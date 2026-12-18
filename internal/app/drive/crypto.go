package drive

import (
	"crypto/cipher"
	"strings"

	"xarcvault/internal/app/crypto"
)

// New writes use the v2 sealed-secret format, so "is this stored
// value encrypted?" must go through isEncryptedSecret — a
// v1-prefix check alone reads v2 ciphertext as plaintext and
// would seal it a second time.

// isEncryptedSecret reports whether a stored secret value is
// already sealed (any enc:vN: version).
func isEncryptedSecret(stored string) bool {
	return crypto.IsEncryptedSecret(stored)
}

// tokenAEAD builds the AEAD used for token secrets. The key is derived from
// the persisted token_encryption_key (falling back to secret_key), so a fresh
// install and an upgraded one both work without extra configuration.
func (p *Pool) tokenAEAD() (cipher.AEAD, error) {
	key := p.cfg.TokenKey()
	if key == "" {
		key = p.cfg.SecretKey()
	}
	return crypto.NewSecretAEAD(key)
}

// encryptRecord seals every secret field of one token record.
func encryptRecord(aead cipher.AEAD, email string, rec TokenRecord) (TokenRecord, error) {
	bind := func(field string) string { return "drive:" + strings.ToLower(strings.TrimSpace(email)) + ":" + field }
	var err error
	if rec.Token, err = crypto.EncryptSecretBound(aead, rec.Token, bind("token")); err != nil {
		return rec, err
	}
	if rec.RefreshToken, err = crypto.EncryptSecretBound(aead, rec.RefreshToken, bind("refresh_token")); err != nil {
		return rec, err
	}
	if rec.ClientSecret, err = crypto.EncryptSecretBound(aead, rec.ClientSecret, bind("client_secret")); err != nil {
		return rec, err
	}
	return rec, nil
}

// decryptRecord opens every secret field of one token record.
func decryptRecord(aead cipher.AEAD, email string, rec TokenRecord) (TokenRecord, error) {
	bind := func(field string) string { return "drive:" + strings.ToLower(strings.TrimSpace(email)) + ":" + field }
	var err error
	if rec.Token, err = crypto.DecryptSecretBound(aead, rec.Token, bind("token")); err != nil {
		return rec, err
	}
	if rec.RefreshToken, err = crypto.DecryptSecretBound(aead, rec.RefreshToken, bind("refresh_token")); err != nil {
		return rec, err
	}
	if rec.ClientSecret, err = crypto.DecryptSecretBound(aead, rec.ClientSecret, bind("client_secret")); err != nil {
		return rec, err
	}
	return rec, nil
}
