package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/crypto"
	"xarchive/internal/app/drive"
)

// Backup export/import. The backup contains oauth_config.json and
// oauth_tokens.json exactly as stored (secrets encrypted at rest), including
// the keys that decrypt them — that is what makes a restore on a fresh
// install work, and also why the file must be treated as a secret. Contents
// are never logged. Routes attach RequireAuth.

type backupFile struct {
	Version    int                        `json:"version"`
	ExportedAt string                     `json:"exported_at"`
	Warning    string                     `json:"warning"`
	Config     map[string]json.RawMessage `json:"config"`
	Tokens     map[string]json.RawMessage `json:"tokens"`
}

const backupWarning = "SENSITIVE: this file contains the keys that decrypt every stored secret. Store it like a password."

func readRawObject(path string) (map[string]json.RawMessage, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]json.RawMessage{}, nil
		}
		return nil, err
	}
	out := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("%s is corrupt: %w", filepath.Base(path), err)
	}
	return out, nil
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp-%d", path, os.Getpid())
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

// ExportBackup handles GET /api/admin/backup: downloads the backup JSON.
func ExportBackup(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		configRaw, err := readRawObject(cfg.ConfigPath())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to read the config for backup: "+err.Error())
			return
		}
		tokensRaw, err := readRawObject(filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json"))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to read the token store for backup: "+err.Error())
			return
		}
		backup := backupFile{
			Version:    1,
			ExportedAt: time.Now().UTC().Format(time.RFC3339),
			Warning:    backupWarning,
			Config:     configRaw,
			Tokens:     tokensRaw,
		}
		auditLog(cfg, "backup_exported", fmt.Sprintf("%d account(s)", len(tokensRaw)))
		filename := "xarchive-backup-" + time.Now().Format("20060102") + ".json"
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", contentDisposition(filename))
		_ = json.NewEncoder(w).Encode(backup)
	})
}

// backupConfigString extracts a string field from the raw backup config.
func backupConfigString(cfg map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := cfg[key]
	if !ok {
		return "", false
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", false
	}
	return v, true
}

// validateBackup checks the backup fully BEFORE anything on disk is
// touched: required keys present and non-empty, and every encrypted secret
// (client_secret, totp_secret, token records) actually decryptable with
// the keys inside the backup. Returns an error describing the first
// problem; contents are never included in the message.
func validateBackup(backup *backupFile) error {
	secretKey, ok := backupConfigString(backup.Config, "secret_key")
	if !ok || strings.TrimSpace(secretKey) == "" ||
		secretKey == "SUPER_SECRET_SECURITY_KEY_CHANGE_ME" {
		return fmt.Errorf("backup config has no usable secret_key")
	}
	tokenKey, hasTokenKey := backupConfigString(backup.Config, "token_encryption_key")
	if hasTokenKey && strings.TrimSpace(tokenKey) == "" {
		return fmt.Errorf("backup config token_encryption_key is empty")
	}
	if hash, ok := backupConfigString(backup.Config, "admin_password_hash"); !ok || strings.TrimSpace(hash) == "" {
		return fmt.Errorf("backup config has no admin_password_hash; refusing to import a backup that would lock the admin out")
	}
	if raw, present := backup.Config["admin_username"]; present {
		var name string
		if err := json.Unmarshal(raw, &name); err != nil || strings.TrimSpace(name) == "" {
			return fmt.Errorf("backup config admin_username is invalid")
		}
	}
	encKey := tokenKey
	if encKey == "" {
		encKey = secretKey
	}
	aead, err := crypto.NewSecretAEAD(encKey)
	if err != nil {
		return fmt.Errorf("backup encryption keys are unusable")
	}
	for _, key := range []string{"client_secret", "totp_secret"} {
		if v, present := backupConfigString(backup.Config, key); present && v != "" {
			if _, err := crypto.DecryptSecret(aead, v); err != nil {
				return fmt.Errorf("backup %s cannot be decrypted with the backup keys", key)
			}
		}
	}
	for email, raw := range backup.Tokens {
		if strings.TrimSpace(email) == "" {
			return fmt.Errorf("backup token record has an empty account key")
		}
		var rec drive.TokenRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return fmt.Errorf("backup token record for %s is invalid", email)
		}
		refresh, err := crypto.DecryptSecret(aead, rec.RefreshToken)
		if err != nil || strings.TrimSpace(refresh) == "" {
			return fmt.Errorf("backup token record for %s has no usable refresh token", email)
		}
		for _, field := range []string{rec.Token, rec.ClientSecret} {
			if _, err := crypto.DecryptSecret(aead, field); err != nil {
				return fmt.Errorf("backup token record for %s cannot be decrypted with the backup keys", email)
			}
		}
	}
	return nil
}

// ImportBackup handles POST /api/admin/backup: validates the uploaded
// backup completely (including decryptability with its own keys and a
// trial config load from a temp file) before touching disk, then replaces
// config + token store keeping .bak copies. Any failure after the first
// write rolls both files back and reloads the previous state. On success
// the session version is bumped so JWTs from before the restore —
// including ones the backup itself would resurrect — stay dead, and the
// admin signs in again with the restored credentials.
func ImportBackup(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(io.LimitReader(r.Body, (5<<20)+1))
		if err != nil || len(data) > 5<<20 {
			writeErr(w, http.StatusBadRequest, "Backup file is too large or unreadable.")
			return
		}
		var backup backupFile
		if err := json.Unmarshal(data, &backup); err != nil {
			writeErr(w, http.StatusBadRequest, "Backup file is not valid JSON.")
			return
		}
		if backup.Version != 1 || backup.Config == nil {
			writeErr(w, http.StatusBadRequest, "Unsupported backup format.")
			return
		}
		if backup.Tokens == nil {
			backup.Tokens = map[string]json.RawMessage{}
		}
		if err := validateBackup(&backup); err != nil {
			writeErr(w, http.StatusBadRequest, "Invalid backup: "+err.Error()+".")
			return
		}

		configJSON, err := json.MarshalIndent(backup.Config, "", "  ")
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Backup config is invalid.")
			return
		}
		configJSON = append(configJSON, '\n')
		tokensJSON, err := json.MarshalIndent(backup.Tokens, "", "  ")
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Backup token store is invalid.")
			return
		}
		tokensJSON = append(tokensJSON, '\n')

		// Trial-load the restored config from a temp file in the same
		// directory, so a config that would fail startup is rejected
		// while the live files are still untouched.
		tmpConfig := cfg.ConfigPath() + ".import-check"
		if err := writeFileAtomic(tmpConfig, configJSON); err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to stage the restored config: "+err.Error())
			return
		}
		_, loadErr := config.Load(tmpConfig)
		// Load may have migrated plaintext secrets in the temp file; use
		// its final bytes as the config to install.
		if staged, rerr := os.ReadFile(tmpConfig); rerr == nil {
			configJSON = staged
		}
		_ = os.Remove(tmpConfig)
		if loadErr != nil {
			writeErr(w, http.StatusBadRequest, "Restored config failed validation: "+loadErr.Error())
			return
		}

		tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
		prevConfig, prevConfigErr := os.ReadFile(cfg.ConfigPath())
		prevTokens, prevTokensErr := os.ReadFile(tokensPath)
		// Keep .bak copies of what is being replaced.
		if prevConfigErr == nil {
			_ = os.WriteFile(cfg.ConfigPath()+".bak", prevConfig, 0o600)
		}
		if prevTokensErr == nil {
			_ = os.WriteFile(tokensPath+".bak", prevTokens, 0o600)
		}

		rollback := func() {
			if prevConfigErr == nil {
				_ = writeFileAtomic(cfg.ConfigPath(), prevConfig)
			} else {
				_ = os.Remove(cfg.ConfigPath())
			}
			if pool != nil {
				if prevTokensErr == nil {
					_ = pool.ReplaceTokensRaw(prevTokens)
				} else {
					_ = os.Remove(tokensPath)
				}
			} else if prevTokensErr == nil {
				_ = writeFileAtomic(tokensPath, prevTokens)
			} else {
				_ = os.Remove(tokensPath)
			}
			_ = cfg.ReloadFromDisk()
			if pool != nil {
				_ = pool.Load(r.Context())
			}
		}
		fail := func(msg string, err error) {
			rollback()
			writeErr(w, http.StatusInternalServerError, msg+err.Error()+" (previous configuration restored)")
		}

		if err := writeFileAtomic(cfg.ConfigPath(), configJSON); err != nil {
			fail("Failed to write the restored config: ", err)
			return
		}
		if err := cfg.ReloadFromDisk(); err != nil {
			fail("Restored config failed to load: ", err)
			return
		}
		if pool != nil {
			if err := pool.ReplaceTokensRaw(tokensJSON); err != nil {
				fail("Failed to write the restored token store: ", err)
				return
			}
			if err := pool.Load(r.Context()); err != nil {
				fail("Restored accounts failed to load: ", err)
				return
			}
		} else if err := writeFileAtomic(tokensPath, tokensJSON); err != nil {
			fail("Failed to write the restored token store: ", err)
			return
		}
		// Kill every session from before the restore, including any the
		// backup's own secret_key/session_version would resurrect.
		if _, err := cfg.BumpSessionVersion(); err != nil {
			fail("Restored, but revoking old sessions failed: ", err)
			return
		}
		auditLog(cfg, "backup_imported", fmt.Sprintf("%d account(s)", len(backup.Tokens)))
		setSessionCookie(cfg, w, r, "", -1)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":       true,
			"accounts": len(backup.Tokens),
			"message":  "Backup restored. Sign in again with the restored credentials.",
		})
	})
}
