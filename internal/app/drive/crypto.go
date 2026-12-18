package drive

import (
	"crypto/cipher"

	"xarcvault/internal/app/crypto"
)

// encPrefix marks a stored secret as encrypted (AES-256-GCM). Values without
// the prefix are legacy plaintext and are read as-is, then re-encrypted on the
// next write so an existing store migrates itself in place.
const encPrefix = crypto.EncPrefix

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
