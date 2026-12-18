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

// secretBinding is the AAD binding for one token-record field. The
// email is canonicalized exactly like every other account identity
// (NormalizeAccountEmail: TrimIdentifier — whitespace AND U+FEFF —
// then lowercase), matching backup reseal. The previous binding
// used TrimSpace only, so a record stored under a FEFF-edged key
// was sealed bound to a spelling backup/drive could not reproduce
// after normalization, and hand-renaming a non-canonical key to
// the real email orphaned the record. Binding the canonical form
// means the ciphertext follows the account, not the raw key.
func secretBinding(email, field string) string {
	return "drive:" + NormalizeAccountEmail(email) + ":" + field
}

// legacySecretBinding is the pre-round-3 binding (TrimSpace, no
// FEFF strip, raw-key spelling). Decrypt tries it as a fallback so
// records sealed under a non-canonical key still open once and are
// then resealed under the canonical binding by
// ensureTokensEncrypted / the next mutation.
func legacySecretBinding(email, field string) string {
	return "drive:" + strings.ToLower(strings.TrimSpace(email)) + ":" + field
}

// decryptSecretField opens one stored secret field, trying the
// canonical binding first and the legacy raw-key binding second
// (each with the unbound/v1/plaintext migration fallback inside
// DecryptSecretBound).
func decryptSecretField(aead cipher.AEAD, email, field, stored string) (string, error) {
	plain, err := crypto.DecryptSecretBound(aead, stored, secretBinding(email, field))
	if err == nil {
		return plain, nil
	}
	if legacy := legacySecretBinding(email, field); legacy != secretBinding(email, field) {
		if plain, lerr := crypto.DecryptSecretBound(aead, stored, legacy); lerr == nil {
			return plain, nil
		}
	}
	return "", err
}

// encryptSecretField seals one field in canonical-bound form.
func encryptSecretField(aead cipher.AEAD, email, field, plain string) (string, error) {
	return crypto.EncryptSecretBound(aead, plain, secretBinding(email, field))
}

// secretFieldNeedsReseal reports whether a stored field is not in
// the current canonical-bound v2 form but CAN be opened (so a
// reseal can actually migrate it): legacy plaintext, v1, unbound
// v2, or bound to the legacy raw-key spelling. A value that does
// not open at all (wrong key, unknown version, transplanted
// bound ciphertext) does not count — resealing cannot fix it and
// counting it would rewrite the store on every load forever.
func secretFieldNeedsReseal(aead cipher.AEAD, email, field, stored string) bool {
	if stored == "" {
		return false
	}
	if !crypto.SecretNeedsReseal(aead, stored, secretBinding(email, field)) {
		return false
	}
	_, err := decryptSecretField(aead, email, field, stored)
	return err == nil
}

// encryptRecord seals every secret field of one token record.
func encryptRecord(aead cipher.AEAD, email string, rec TokenRecord) (TokenRecord, error) {
	var err error
	if rec.Token, err = crypto.EncryptSecretBound(aead, rec.Token, secretBinding(email, "token")); err != nil {
		return rec, err
	}
	if rec.RefreshToken, err = crypto.EncryptSecretBound(aead, rec.RefreshToken, secretBinding(email, "refresh_token")); err != nil {
		return rec, err
	}
	if rec.ClientSecret, err = crypto.EncryptSecretBound(aead, rec.ClientSecret, secretBinding(email, "client_secret")); err != nil {
		return rec, err
	}
	return rec, nil
}

// decryptRecord opens every secret field of one token record.
func decryptRecord(aead cipher.AEAD, email string, rec TokenRecord) (TokenRecord, error) {
	var err error
	if rec.Token, err = decryptSecretField(aead, email, "token", rec.Token); err != nil {
		return rec, err
	}
	if rec.RefreshToken, err = decryptSecretField(aead, email, "refresh_token", rec.RefreshToken); err != nil {
		return rec, err
	}
	if rec.ClientSecret, err = decryptSecretField(aead, email, "client_secret", rec.ClientSecret); err != nil {
		return rec, err
	}
	return rec, nil
}
