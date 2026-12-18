package drive

import (
	"crypto/cipher"

	"xarcvault/internal/app/crypto"
)

// encPrefix is the legacy v1 sealed-secret prefix. New writes use
// the v2 format, so "is this stored value encrypted?" must go
// through isEncryptedSecret — a v1-prefix check alone reads v2
// ciphertext as plaintext and would seal it a second time.
const encPrefix = crypto.EncPrefix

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
func encryptRecord(aead cipher.AEAD, rec TokenRecord) (TokenRecord, error) {
	var err error
	if rec.Token, err = crypto.EncryptSecret(aead, rec.Token); err != nil {
		return rec, err
	}
	if rec.RefreshToken, err = crypto.EncryptSecret(aead, rec.RefreshToken); err != nil {
		return rec, err
	}
	if rec.ClientSecret, err = crypto.EncryptSecret(aead, rec.ClientSecret); err != nil {
		return rec, err
	}
	return rec, nil
}

// decryptRecord opens every secret field of one token record.
func decryptRecord(aead cipher.AEAD, rec TokenRecord) (TokenRecord, error) {
	var err error
	if rec.Token, err = crypto.DecryptSecret(aead, rec.Token); err != nil {
		return rec, err
	}
	if rec.RefreshToken, err = crypto.DecryptSecret(aead, rec.RefreshToken); err != nil {
		return rec, err
	}
	if rec.ClientSecret, err = crypto.DecryptSecret(aead, rec.ClientSecret); err != nil {
		return rec, err
	}
	return rec, nil
}
