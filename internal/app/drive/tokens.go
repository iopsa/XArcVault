package drive

import (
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
// is restored, instead of failing the whole pool load.
func (p *Pool) ReadTokens() map[string]TokenRecord {
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	out := map[string]TokenRecord{}
	data, err := os.ReadFile(p.tokensPath())
	if err != nil {
		if !os.IsNotExist(err) {
			logErr("Failed to read oauth_tokens.json:", err)
		}
		return out
	}
	if err := json.Unmarshal(data, &out); err != nil {
		logErr("oauth_tokens.json is corrupt, no accounts loaded:", err)
		return map[string]TokenRecord{}
	}
	aead, err := p.tokenAEAD()
	if err != nil {
		logErr("Token encryption key unavailable:", err)
		return map[string]TokenRecord{}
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
	return out
}

// MutateTokens implements mutateOAuthTokens(): serialized read-modify-
// write with atomic 0600 temp-file rename.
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
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &tokens); err != nil {
			return fmt.Errorf("parsing oauth_tokens.json: %w", err)
		}
	}
	aead, err := p.tokenAEAD()
	if err != nil {
		return err
	}
	// The mutator always sees plaintext. Records that cannot be decrypted are
	// left untouched so they are neither dropped nor double-encrypted.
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
	tmp := fmt.Sprintf("%s.tmp-%d-%d-%s", path, os.Getpid(), time.Now().UnixMilli(), randHex(4))
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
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
// connect/remove mutations. The content is stored exactly as given
// (secrets already encrypted at rest in the backup).
func (p *Pool) ReplaceTokensRaw(data []byte) error {
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	path := p.tokensPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp-%d-%s", path, os.Getpid(), randHex(4))
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
