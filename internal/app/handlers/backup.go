package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"xarchive/internal/app/config"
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

// ImportBackup handles POST /api/admin/backup: validates the uploaded backup,
// replaces config + token store (keeping .bak copies), reloads both, and
// clears the session cookie — the restored secret_key may differ, so the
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
		// Validate token records have the expected shape before touching disk.
		for email, raw := range backup.Tokens {
			var rec drive.TokenRecord
			if err := json.Unmarshal(raw, &rec); err != nil {
				writeErr(w, http.StatusBadRequest, "Backup token record for "+email+" is invalid.")
				return
			}
		}
		// The config must carry the keys that decrypt the stored secrets,
		// otherwise the restore would strand every account.
		if _, ok := backup.Config["secret_key"]; !ok {
			if _, ok := backup.Config["token_encryption_key"]; !ok {
				writeErr(w, http.StatusBadRequest, "Backup config has no secret keys; refusing to import.")
				return
			}
		}

		configJSON, err := json.MarshalIndent(backup.Config, "", "  ")
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Backup config is invalid.")
			return
		}
		tokensJSON, err := json.MarshalIndent(backup.Tokens, "", "  ")
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Backup token store is invalid.")
			return
		}

		// Keep .bak copies of what is being replaced.
		if prev, err := os.ReadFile(cfg.ConfigPath()); err == nil {
			_ = os.WriteFile(cfg.ConfigPath()+".bak", prev, 0o600)
		}
		tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
		if prev, err := os.ReadFile(tokensPath); err == nil {
			_ = os.WriteFile(tokensPath+".bak", prev, 0o600)
		}

		if err := writeFileAtomic(cfg.ConfigPath(), append(configJSON, '\n')); err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to write the restored config: "+err.Error())
			return
		}
		if err := cfg.ReloadFromDisk(); err != nil {
			writeErr(w, http.StatusInternalServerError, "Restored config failed to load: "+err.Error())
			return
		}
		if err := writeFileAtomic(tokensPath, append(tokensJSON, '\n')); err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to write the restored token store: "+err.Error())
			return
		}
		if pool != nil {
			if err := pool.Load(r.Context()); err != nil {
				writeErr(w, http.StatusInternalServerError, "Restored accounts failed to load: "+err.Error())
				return
			}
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
