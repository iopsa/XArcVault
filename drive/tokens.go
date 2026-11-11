package drive

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ReadTokens parses oauth_tokens.json (empty map if missing/corrupt).
func (p *Pool) ReadTokens() map[string]TokenRecord {
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	out := map[string]TokenRecord{}
	data, err := os.ReadFile(p.tokensPath())
	if err != nil {
		return out
	}
	_ = json.Unmarshal(data, &out)
	return out
}

// MutateTokens mirrors server.js mutateOAuthTokens(): serialized read-modify-
// write with atomic 0600 temp-file rename.
func (p *Pool) MutateTokens(mutator func(map[string]TokenRecord) error) error {
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	path := p.tokensPath()
	tokens := map[string]TokenRecord{}
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &tokens); err != nil {
			return fmt.Errorf("Gagal parse oauth_tokens.json: %w", err)
		}
	}
	if err := mutator(tokens); err != nil {
		return err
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

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
