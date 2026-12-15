package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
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
// are never logged. Routes attach RequireAuth, and both directions
// additionally require step-up proof (see login.go): export takes it
// from the X-Step-Up-Password / X-Step-Up-Totp headers, import from
// those headers or step_up_password / step_up_totp fields alongside
// the backup object.

type backupFile struct {
	Version    int                        `json:"version"`
	ExportedAt string                     `json:"exported_at"`
	Warning    string                     `json:"warning"`
	Config     map[string]json.RawMessage `json:"config"`
	Tokens     map[string]json.RawMessage `json:"tokens"`
	// Step-up proof for import; never part of an exported file.
	StepUpPassword string `json:"step_up_password,omitempty"`
	StepUpTOTP     string `json:"step_up_totp,omitempty"`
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
	if out == nil {
		return nil, fmt.Errorf("%s is corrupt: top level is not an object", filepath.Base(path))
	}
	return out, nil
}

// writeFileAtomic writes via os.CreateTemp in the same directory,
// fsyncs, renames, and fsyncs the directory. 0600 throughout.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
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

// ExportBackup handles GET /api/admin/backup: downloads the backup JSON.
// Step-up proof comes from the X-Step-Up-* headers. The snapshot is
// taken under the config write lock so it cannot tear against a
// concurrent settings change or import; token mutations (connect /
// remove) swap the store atomically, and the keys that decrypt them
// cannot change while the lock is held.
func ExportBackup(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !verifyStepUp(cfg, w, r, nil, true) {
			return
		}
		unlock := cfg.LockWrites()
		defer unlock()

		configRaw, err := readRawObject(cfg.ConfigPath())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to read the config for backup: "+err.Error())
			return
		}
		// An env-supplied token key is never persisted, so it cannot be
		// in the backup either; exporting anyway would produce a file
		// whose tokens are undecryptable on restore. Fail loudly.
		if cfg.TokenKeyFromEnv() {
			fileKey, _ := backupConfigString(configRaw, "token_encryption_key")
			if fileKey != cfg.TokenKey() {
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"detail": "The token encryption key comes from the TOKEN_ENCRYPTION_KEY environment variable and is not stored in the config file, so a backup would not be restorable. Unset the variable (after putting the key in oauth_config.json) to export a backup.",
					"code":   "env_secret_not_exportable",
				})
				return
			}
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

// backupConfigInt extracts a strict non-negative integer field.
func backupConfigInt(cfg map[string]json.RawMessage, key string) (int64, bool, error) {
	raw, ok := cfg[key]
	if !ok {
		return 0, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return 0, true, fmt.Errorf("backup config %s is invalid", key)
	}
	switch n := v.(type) {
	case json.Number:
		parsed, err := n.Int64()
		if err != nil || parsed < 0 || parsed > 1<<53-1 {
			return 0, true, fmt.Errorf("backup config %s must be a non-negative integer", key)
		}
		return parsed, true, nil
	case string:
		var parsed int64
		if _, err := fmt.Sscan(strings.TrimSpace(n), &parsed); err != nil || parsed < 0 {
			return 0, true, fmt.Errorf("backup config %s must be a non-negative integer", key)
		}
		// Sscan accepts trailing junk prefixes; require exact digits.
		if strings.TrimSpace(n) != fmt.Sprint(parsed) {
			return 0, true, fmt.Errorf("backup config %s must be a non-negative integer", key)
		}
		return parsed, true, nil
	default:
		return 0, true, fmt.Errorf("backup config %s must be a non-negative integer", key)
	}
}

var backupStringKeys = []string{
	"secret_key", "token_encryption_key", "client_id", "client_secret",
	"redirect_uri", "admin_password_hash", "admin_username", "totp_secret",
	"root_folder_id", "primary_download_account", "backend_url", "auth_url",
}

// validateBackup checks the backup fully BEFORE anything on disk is
// touched. It is deliberately strict — a backup is a credential file,
// and importing a malformed one must never lock the admin out, resurrect
// sessions, or install undecryptable/plaintext secrets:
//
//   - secret_key and token_encryption_key are both required, at least
//     32 chars, and different from each other (a legacy backup without
//     a token key, whose tokens were sealed under secret_key, is
//     rejected rather than trial-loaded into minting a fresh key that
//     makes every token undecryptable);
//   - admin_password_hash is a well-formed bcrypt hash with cost 4-16;
//   - known config keys have exactly their expected JSON types;
//   - client_secret / totp_secret / token secret fields are enc:v1:
//     sealed (never plaintext) and decryptable with the backup's key;
//   - a TOTP secret decodes to >=16 bytes and its replay counter is
//     not in the future (a future counter would reject every code);
//   - every token record is a strict object with a usable refresh
//     token and the Drive scope, keyed by a lowercase email.
//
// Returns the backup's session_version. Contents are never included in
// error messages.
func validateBackup(backup *backupFile) (int64, error) {
	if len(backup.Config) > 256 {
		return 0, fmt.Errorf("backup config has too many keys")
	}
	if len(backup.Tokens) > 1000 {
		return 0, fmt.Errorf("backup has too many token records")
	}
	if backup.ExportedAt != "" {
		if _, err := time.Parse(time.RFC3339, backup.ExportedAt); err != nil {
			return 0, fmt.Errorf("backup exported_at is invalid")
		}
	}
	for _, key := range backupStringKeys {
		if raw, present := backup.Config[key]; present {
			var v string
			if err := json.Unmarshal(raw, &v); err != nil {
				return 0, fmt.Errorf("backup config %s must be a string", key)
			}
		}
	}
	secretKey, ok := backupConfigString(backup.Config, "secret_key")
	if !ok || len(secretKey) < 32 || secretKey == "SUPER_SECRET_SECURITY_KEY_CHANGE_ME" {
		return 0, fmt.Errorf("backup config secret_key is missing or too short (minimum 32 characters)")
	}
	tokenKey, ok := backupConfigString(backup.Config, "token_encryption_key")
	if !ok || len(tokenKey) < 32 {
		return 0, fmt.Errorf("backup config token_encryption_key is missing or too short (minimum 32 characters); legacy backups without one cannot be imported")
	}
	if tokenKey == secretKey {
		return 0, fmt.Errorf("backup config token_encryption_key must differ from secret_key")
	}
	hash, ok := backupConfigString(backup.Config, "admin_password_hash")
	if !ok || hash == "" {
		return 0, fmt.Errorf("backup config has no admin_password_hash; refusing to import a backup that would lock the admin out")
	}
	if cost, valid := crypto.BcryptCost(hash); !valid || cost < 4 || cost > 16 {
		return 0, fmt.Errorf("backup config admin_password_hash is not a valid bcrypt hash with cost 4-16")
	}
	if name, present := backupConfigString(backup.Config, "admin_username"); present {
		if strings.TrimSpace(name) == "" || len(name) > 64 || strings.ContainsAny(name, " \t\r\n") {
			return 0, fmt.Errorf("backup config admin_username is invalid")
		}
	}
	if clientID, present := backupConfigString(backup.Config, "client_id"); present && clientID != "" {
		if !strings.HasSuffix(clientID, ".apps.googleusercontent.com") || len(clientID) > 512 {
			return 0, fmt.Errorf("backup config client_id is invalid")
		}
	}
	if uri, present := backupConfigString(backup.Config, "redirect_uri"); present && uri != "" && !validRedirectURI(uri) {
		return 0, fmt.Errorf("backup config redirect_uri is invalid")
	}
	for _, key := range []string{"backend_url", "auth_url"} {
		if u, present := backupConfigString(backup.Config, key); present && u != "" && !validHTTPURL(u) {
			return 0, fmt.Errorf("backup config %s is invalid", key)
		}
	}
	if primary, present := backupConfigString(backup.Config, "primary_download_account"); present && primary != "" && !emailRe.MatchString(primary) {
		return 0, fmt.Errorf("backup config primary_download_account is invalid")
	}
	if raw, present := backup.Config["admin_domain_only"]; present {
		var b bool
		var str string
		if json.Unmarshal(raw, &b) != nil {
			if json.Unmarshal(raw, &str) != nil {
				return 0, fmt.Errorf("backup config admin_domain_only must be a boolean")
			}
			switch strings.ToLower(strings.TrimSpace(str)) {
			case "1", "true", "yes", "on", "0", "false", "no", "off":
			default:
				return 0, fmt.Errorf("backup config admin_domain_only must be a boolean")
			}
		}
	}
	if _, _, err := backupConfigInt(backup.Config, "account_storage_cap_bytes"); err != nil {
		return 0, err
	}
	backupSV, _, err := backupConfigInt(backup.Config, "session_version")
	if err != nil {
		return 0, err
	}
	totpCounter, counterPresent, err := backupConfigInt(backup.Config, "totp_last_counter")
	if err != nil {
		return 0, err
	}
	// A counter ahead of now would make every authenticator code a
	// "replay" until wall-clock catches up. Old counters (an old
	// backup) are fine. One step of drift is allowed.
	if counterPresent && totpCounter > time.Now().Unix()/30+1 {
		return 0, fmt.Errorf("backup config totp_last_counter is in the future")
	}

	aead, err := crypto.NewSecretAEAD(tokenKey)
	if err != nil {
		return 0, fmt.Errorf("backup encryption keys are unusable")
	}
	for _, key := range []string{"client_secret", "totp_secret"} {
		v, present := backupConfigString(backup.Config, key)
		if !present || v == "" {
			continue
		}
		if !strings.HasPrefix(v, crypto.EncPrefix) {
			return 0, fmt.Errorf("backup %s is stored in plaintext; refusing to import", key)
		}
		plain, err := crypto.DecryptSecret(aead, v)
		if err != nil {
			return 0, fmt.Errorf("backup %s cannot be decrypted with the backup keys", key)
		}
		if key == "totp_secret" {
			if n, err := crypto.TOTPSecretBytes(plain); err != nil || n < 16 {
				return 0, fmt.Errorf("backup totp_secret is not a valid base32 secret of at least 16 bytes")
			}
			if !counterPresent {
				return 0, fmt.Errorf("backup config totp_last_counter is missing")
			}
		}
	}
	if v, present := backupConfigString(backup.Config, "totp_secret"); (!present || v == "") && counterPresent && totpCounter != 0 {
		return 0, fmt.Errorf("backup config totp_last_counter is set without a totp_secret")
	}

	seen := map[string]bool{}
	readable := 0
	for email, raw := range backup.Tokens {
		lower := strings.ToLower(strings.TrimSpace(email))
		if lower == "" || len(lower) > 320 || !emailRe.MatchString(lower) {
			return 0, fmt.Errorf("backup token record has an invalid account key")
		}
		if seen[lower] {
			return 0, fmt.Errorf("backup has duplicate token records for %s", lower)
		}
		seen[lower] = true
		var rec drive.TokenRecord
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			return 0, fmt.Errorf("backup token record for %s is invalid", lower)
		}
		if rec.RefreshToken == "" || !strings.HasPrefix(rec.RefreshToken, crypto.EncPrefix) {
			return 0, fmt.Errorf("backup token record for %s has no encrypted refresh token", lower)
		}
		refresh, err := crypto.DecryptSecret(aead, rec.RefreshToken)
		if err != nil || strings.TrimSpace(refresh) == "" {
			return 0, fmt.Errorf("backup token record for %s has no usable refresh token", lower)
		}
		for _, field := range []string{rec.Token, rec.ClientSecret} {
			if field == "" {
				continue
			}
			if !strings.HasPrefix(field, crypto.EncPrefix) {
				return 0, fmt.Errorf("backup token record for %s stores a secret in plaintext", lower)
			}
			if _, err := crypto.DecryptSecret(aead, field); err != nil {
				return 0, fmt.Errorf("backup token record for %s cannot be decrypted with the backup keys", lower)
			}
		}
		if rec.ClientID != "" && !strings.HasSuffix(rec.ClientID, ".apps.googleusercontent.com") {
			return 0, fmt.Errorf("backup token record for %s has an invalid client_id", lower)
		}
		if rec.TokenURI != "" && rec.TokenURI != "https://oauth2.googleapis.com/token" {
			return 0, fmt.Errorf("backup token record for %s has an invalid token_uri", lower)
		}
		hasDrive := false
		for _, scope := range rec.Scopes {
			// Scopes may be one space-joined string in older stores.
			for _, s := range strings.Fields(scope) {
				if s == driveScope {
					hasDrive = true
				}
			}
		}
		if !hasDrive {
			return 0, fmt.Errorf("backup token record for %s does not include the Drive scope", lower)
		}
		readable++
	}
	if readable != len(backup.Tokens) {
		return 0, fmt.Errorf("only %d of %d backup token records are readable", readable, len(backup.Tokens))
	}
	return backupSV, nil
}

// normalizeBackupTokens lowercases token record keys for installation.
func normalizeBackupTokens(tokens map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(tokens))
	for email, raw := range tokens {
		out[strings.ToLower(strings.TrimSpace(email))] = raw
	}
	return out
}

// ImportBackup handles POST /api/admin/backup: step-up proof first,
// then validates the uploaded backup completely (including
// decryptability with its own keys and a strict trial config load from
// a temp file that mints nothing) before touching disk. The whole
// replacement runs under the config write lock shared with
// settings/TOTP/session writes, keeping .bak copies; any failure after
// the first write rolls both files back (rollback errors are reported,
// never swallowed) and reloads the previous state. On success the
// session version becomes max(current, backup)+1 so JWTs from before
// the restore — including ones the backup itself would resurrect —
// stay dead, and the admin signs in again with the restored
// credentials.
func ImportBackup(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(io.LimitReader(r.Body, (5<<20)+1))
		if err != nil || len(data) > 5<<20 {
			writeErr(w, http.StatusBadRequest, "Backup file is too large or unreadable.")
			return
		}
		var backup backupFile
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&backup); err != nil {
			writeErr(w, http.StatusBadRequest, "Backup file is not valid JSON.")
			return
		}
		if dec.More() {
			writeErr(w, http.StatusBadRequest, "Backup file is not valid JSON.")
			return
		}
		// Step-up against the CURRENT credentials, before any
		// validation work on the uploaded file.
		if !verifyStepUp(cfg, w, r, map[string]string{
			"step_up_password": backup.StepUpPassword,
			"step_up_totp":     backup.StepUpTOTP,
		}, true) {
			return
		}
		if backup.Version != 1 || backup.Config == nil {
			writeErr(w, http.StatusBadRequest, "Unsupported backup format.")
			return
		}
		if backup.Tokens == nil {
			backup.Tokens = map[string]json.RawMessage{}
		}
		backupSV, err := validateBackup(&backup)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Invalid backup: "+err.Error()+".")
			return
		}
		backup.Tokens = normalizeBackupTokens(backup.Tokens)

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

		// Trial-load the restored config from a unique temp file in the
		// same directory, so a config that would fail startup is
		// rejected while the live files are still untouched. LoadStrict
		// mints no keys and writes nothing.
		tmpFile, err := os.CreateTemp(filepath.Dir(cfg.ConfigPath()), ".import-check-*")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to stage the restored config: "+err.Error())
			return
		}
		tmpConfig := tmpFile.Name()
		defer os.Remove(tmpConfig)
		if _, err := tmpFile.Write(configJSON); err != nil {
			tmpFile.Close()
			writeErr(w, http.StatusInternalServerError, "Failed to stage the restored config: "+err.Error())
			return
		}
		if err := tmpFile.Close(); err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to stage the restored config: "+err.Error())
			return
		}
		if _, err := config.LoadStrict(tmpConfig); err != nil {
			writeErr(w, http.StatusBadRequest, "Restored config failed validation: "+err.Error())
			return
		}

		unlock := cfg.LockWrites()
		defer unlock()

		tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
		prevConfig, prevConfigErr := os.ReadFile(cfg.ConfigPath())
		if prevConfigErr != nil && !os.IsNotExist(prevConfigErr) {
			// Never proceed (and never delete the live file in a
			// rollback) when the previous state cannot be captured.
			writeErr(w, http.StatusInternalServerError,
				"Failed to read the current config before import: "+prevConfigErr.Error())
			return
		}
		var prevTokens []byte
		var prevTokensErr error
		if pool != nil {
			prevTokens, prevTokensErr = pool.SnapshotTokensRaw()
		} else {
			prevTokens, prevTokensErr = os.ReadFile(tokensPath)
		}
		if prevTokensErr != nil && !os.IsNotExist(prevTokensErr) {
			writeErr(w, http.StatusInternalServerError,
				"Failed to read the current token store before import: "+prevTokensErr.Error())
			return
		}
		currentSV := cfg.SessionVersion()
		targetSV := backupSV
		if currentSV > targetSV {
			targetSV = currentSV
		}
		targetSV++

		// Keep .bak copies of what is being replaced; abort before
		// mutating anything if they cannot be written.
		if prevConfigErr == nil {
			if err := writeFileAtomic(cfg.ConfigPath()+".bak", prevConfig); err != nil {
				writeErr(w, http.StatusInternalServerError, "Failed to back up the current config: "+err.Error())
				return
			}
		}
		if prevTokensErr == nil {
			if err := writeFileAtomic(tokensPath+".bak", prevTokens); err != nil {
				writeErr(w, http.StatusInternalServerError, "Failed to back up the current token store: "+err.Error())
				return
			}
		}

		rollback := func() error {
			var errs []error
			if prevConfigErr == nil {
				if err := writeFileAtomic(cfg.ConfigPath(), prevConfig); err != nil {
					errs = append(errs, fmt.Errorf("restoring config file: %w", err))
				}
			} else if err := os.Remove(cfg.ConfigPath()); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fmt.Errorf("removing imported config file: %w", err))
			}
			if pool != nil {
				if prevTokensErr == nil {
					if err := pool.ReplaceTokensRaw(prevTokens); err != nil {
						errs = append(errs, fmt.Errorf("restoring token store: %w", err))
					}
				} else if err := pool.RemoveTokensFile(); err != nil {
					errs = append(errs, fmt.Errorf("removing imported token store: %w", err))
				}
			} else if prevTokensErr == nil {
				if err := writeFileAtomic(tokensPath, prevTokens); err != nil {
					errs = append(errs, fmt.Errorf("restoring token store: %w", err))
				}
			} else if err := os.Remove(tokensPath); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fmt.Errorf("removing imported token store: %w", err))
			}
			if err := cfg.ReloadFromDiskLocked(); err != nil {
				errs = append(errs, fmt.Errorf("reloading previous config: %w", err))
			}
			if pool != nil {
				if err := pool.Load(r.Context()); err != nil {
					errs = append(errs, fmt.Errorf("reloading previous accounts: %w", err))
				}
			}
			return errors.Join(errs...)
		}
		fail := func(msg string, err error) {
			if rerr := rollback(); rerr != nil {
				writeErr(w, http.StatusInternalServerError,
					msg+err.Error()+" (ROLLBACK FAILED: "+rerr.Error()+
						"; restore oauth_config.json.bak / oauth_tokens.json.bak manually)")
				return
			}
			writeErr(w, http.StatusInternalServerError, msg+err.Error()+" (previous configuration restored)")
		}

		if err := writeFileAtomic(cfg.ConfigPath(), configJSON); err != nil {
			fail("Failed to write the restored config: ", err)
			return
		}
		if err := cfg.ReloadFromDiskLocked(); err != nil {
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
			// Every backup record must be readable under the live
			// configuration (e.g. an env token key could differ from
			// the backup's); a short count means accounts would
			// silently vanish, so roll back instead.
			if got := len(pool.ReadTokens()); got != len(backup.Tokens) {
				fail("Restored accounts failed verification: ",
					fmt.Errorf("only %d of %d token records are readable", got, len(backup.Tokens)))
				return
			}
		} else if err := writeFileAtomic(tokensPath, tokensJSON); err != nil {
			fail("Failed to write the restored token store: ", err)
			return
		}
		// Kill every session from before the restore, including any the
		// backup's own secret_key/session_version would resurrect.
		if err := cfg.SetSessionVersionLocked(targetSV); err != nil {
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
