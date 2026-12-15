package drive

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ReadTokens parses oauth_tokens.json and decrypts every stored secret (empty
// map if missing; a corrupt or unreadable store is logged loudly, never
// silently treated as "no accounts"). Records whose ciphertext cannot be opened with the
// configured key are skipped: the account simply stays unusable until the key
// is restored, instead of failing the whole pool load. Callers that must
// distinguish "no accounts" from "store broken" use ReadTokensErr.
func (p *Pool) ReadTokens() map[string]TokenRecord {
	out, err := p.ReadTokensErr()
	if err != nil {
		logErr("Failed to read oauth_tokens.json:", err)
		return map[string]TokenRecord{}
	}
	return out
}

// ReadTokensErr is ReadTokens with the store-level error surfaced: a
// non-NotExist read failure, corrupt JSON, or an unavailable encryption
// key is an error (never an empty pool). Individually undecryptable
// records are still skipped and logged.
func (p *Pool) ReadTokensErr() (map[string]TokenRecord, error) {
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	return p.readTokensLocked()
}

// readTokensLocked assumes tokenMu is held.
func (p *Pool) readTokensLocked() (map[string]TokenRecord, error) {
	out := map[string]TokenRecord{}
	data, err := os.ReadFile(p.tokensPath())
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, fmt.Errorf("reading oauth_tokens.json: %w", err)
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("oauth_tokens.json is corrupt: %w", err)
	}
	if out == nil {
		return nil, fmt.Errorf("oauth_tokens.json is corrupt: top level is not an object")
	}
	aead, err := p.tokenAEAD()
	if err != nil {
		return nil, fmt.Errorf("token encryption key unavailable: %w", err)
	}
	for email, rec := range out {
		dec, derr := decryptRecord(aead, rec)
		if derr != nil {
			logErr("Skipping account "+email+" (token cannot be decrypted):", derr)
			delete(out, email)
			continue
		}
		out[email] = dec
	}
	return out, nil
}

// SnapshotTokensRaw returns the token store's raw bytes under tokenMu
// (backup export/import), so the snapshot cannot tear against a
// concurrent mutation. A missing store reports os.IsNotExist.
func (p *Pool) SnapshotTokensRaw() ([]byte, error) {
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	return os.ReadFile(p.tokensPath())
}

// RemoveTokensFile deletes the token store under tokenMu (backup
// rollback to a previously-absent store).
func (p *Pool) RemoveTokensFile() error {
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	err := os.Remove(p.tokensPath())
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// MutateTokens implements mutateOAuthTokens(): serialized read-modify-
// write with atomic 0600 temp-file rename. A store that cannot be read
// (other than simply absent) or parsed fails the mutation — it is never
// overwritten with just the mutated subset.
func (p *Pool) MutateTokens(mutator func(map[string]TokenRecord) error) error {
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	return p.mutateTokensLocked(mutator)
}

// EnsureTokensEncrypted rewrites oauth_tokens.json with every secret sealed.
// It is a no-op once the store is fully encrypted, so calling it on every pool
// load migrates a legacy plaintext store on the first start after the upgrade.
func (p *Pool) EnsureTokensEncrypted() error {
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	path := p.tokensPath()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	tokens := map[string]TokenRecord{}
	if err := json.Unmarshal(data, &tokens); err != nil {
		// Corrupt store: report it; never overwrite it silently.
		return fmt.Errorf("parsing oauth_tokens.json: %w", err)
	}
	if tokensFullyEncrypted(tokens) {
		return nil
	}
	return p.mutateTokensLocked(func(map[string]TokenRecord) error { return nil })
}

func tokensFullyEncrypted(tokens map[string]TokenRecord) bool {
	for _, rec := range tokens {
		if rec.Token != "" && !strings.HasPrefix(rec.Token, encPrefix) {
			return false
		}
		if rec.RefreshToken != "" && !strings.HasPrefix(rec.RefreshToken, encPrefix) {
			return false
		}
		if rec.ClientSecret != "" && !strings.HasPrefix(rec.ClientSecret, encPrefix) {
			return false
		}
	}
	return true
}

func (p *Pool) mutateTokensLocked(mutator func(map[string]TokenRecord) error) error {
	path := p.tokensPath()
	tokens := map[string]TokenRecord{}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &tokens); err != nil {
			return fmt.Errorf("parsing oauth_tokens.json: %w", err)
		}
		if tokens == nil {
			return fmt.Errorf("oauth_tokens.json is corrupt: top level is not an object")
		}
	case os.IsNotExist(err):
		// First account connect creates the store.
	default:
		// Unreadable store: fail instead of treating it as empty and
		// overwriting every other account on write.
		return fmt.Errorf("reading oauth_tokens.json: %w", err)
	}
	aead, err := p.tokenAEAD()
	if err != nil {
		return err
	}
	// The mutator always sees plaintext. Records that cannot be decrypted are
	// left untouched so they are neither dropped nor double-encrypted —
	// except that any plaintext secret field in such a record is still
	// sealed before writing: a refresh token must never be persisted
	// in plaintext just because a sibling field is undecryptable.
	undecryptable := map[string]bool{}
	for email, rec := range tokens {
		dec, derr := decryptRecord(aead, rec)
		if derr != nil {
			logErr("Skipping account "+email+" (token cannot be decrypted):", derr)
			undecryptable[email] = true
			continue
		}
		tokens[email] = dec
	}
	if err := mutator(tokens); err != nil {
		return err
	}
	for email, rec := range tokens {
		if undecryptable[email] {
			sealed, serr := sealPlaintextFields(aead, rec)
			if serr != nil {
				return fmt.Errorf("gagal mengenkripsi token %s: %w", email, serr)
			}
			tokens[email] = sealed
			continue
		}
		enc, eerr := encryptRecord(aead, rec)
		if eerr != nil {
			return fmt.Errorf("gagal mengenkripsi token %s: %w", email, eerr)
		}
		tokens[email] = enc
	}
	out, err := json.MarshalIndent(tokens, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	return writeFileAtomicSync(path, out)
}

// sealPlaintextFields encrypts only the secret fields that are not
// already enc:v1:-sealed, leaving existing ciphertext untouched.
func sealPlaintextFields(aead cipher.AEAD, rec TokenRecord) (TokenRecord, error) {
	// Delegates to encryptRecord on a copy with sealed fields blanked,
	// then restores them, so no field is ever double-encrypted.
	sealed := rec
	restore := map[string]string{}
	if strings.HasPrefix(rec.Token, encPrefix) {
		restore["token"] = rec.Token
		sealed.Token = ""
	}
	if strings.HasPrefix(rec.RefreshToken, encPrefix) {
		restore["refresh"] = rec.RefreshToken
		sealed.RefreshToken = ""
	}
	if strings.HasPrefix(rec.ClientSecret, encPrefix) {
		restore["secret"] = rec.ClientSecret
		sealed.ClientSecret = ""
	}
	enc, err := encryptRecord(aead, sealed)
	if err != nil {
		return rec, err
	}
	if v, ok := restore["token"]; ok {
		enc.Token = v
	}
	if v, ok := restore["refresh"]; ok {
		enc.RefreshToken = v
	}
	if v, ok := restore["secret"]; ok {
		enc.ClientSecret = v
	}
	return enc, nil
}

// writeFileAtomicSync writes via a unique temp file in the same
// directory, fsyncs, renames, and fsyncs the directory. 0600 file,
// 0700 directory creation.
func writeFileAtomicSync(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// The credentials directory holds every token; tighten a
	// pre-existing loose directory.
	if info, err := os.Stat(dir); err == nil && info.Mode().Perm()&0o077 != 0 {
		_ = os.Chmod(dir, 0o700)
	}
	tmpFile, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	defer os.Remove(tmp)
	if err := tmpFile.Chmod(0o600); err != nil {
		tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (p *Pool) tokensPath() string {
	return filepath.Join(p.cfg.CredentialsDir(), "oauth_tokens.json")
}

// randHex is only used to uniquify temp file names, so a time/pid fallback
// is acceptable if the system RNG ever fails.
func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x-%d", time.Now().UnixNano(), os.Getpid())
	}
	return hex.EncodeToString(b)
}

// ReplaceTokensRaw atomically replaces the whole token store with the given
// JSON (backup import), serialized under tokenMu so it cannot race account
// connect/remove mutations. The content is validated and any plaintext
// secret field is sealed before writing, so this path can never persist
// a plaintext refresh token either; corrupt JSON is rejected instead of
// installed.
func (p *Pool) ReplaceTokensRaw(data []byte) error {
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	tokens := map[string]TokenRecord{}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&tokens); err != nil {
		return fmt.Errorf("parsing replacement token store: %w", err)
	}
	if tokens == nil {
		return fmt.Errorf("replacement token store is not an object")
	}
	if !tokensFullyEncrypted(tokens) {
		aead, err := p.tokenAEAD()
		if err != nil {
			return err
		}
		for email, rec := range tokens {
			sealed, serr := sealPlaintextFields(aead, rec)
			if serr != nil {
				return fmt.Errorf("gagal mengenkripsi token %s: %w", email, serr)
			}
			tokens[email] = sealed
		}
		out, err := json.MarshalIndent(tokens, "", "  ")
		if err != nil {
			return err
		}
		data = append(out, '\n')
	}
	return writeFileAtomicSync(p.tokensPath(), data)
}
