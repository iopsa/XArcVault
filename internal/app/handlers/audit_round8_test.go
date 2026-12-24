package handlers

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
)

// Round 8 #4: an env-locked ACCOUNT_STORAGE_CAP_BYTES over the
// panel's 1 PiB (1048576 GiB) input limit is legitimate (the env
// accepts any non-negative int64), and the untouched settings field
// resubmits it as a GiB value over that limit. That resubmit must
// be recognised as matching the env value — not reported in
// discarded_env_locked_fields on every save — while a genuinely
// different or invalid value still is.
func TestSettingsEnvLockedCapOverOnePiBUntouchedResubmit(t *testing.T) {
	type saveResult struct {
		ChangedFields   []string `json:"changed_fields"`
		DiscardedFields []string `json:"discarded_env_locked_fields"`
	}
	post := func(t *testing.T, cfg *config.Config, overrides map[string]string) (int, saveResult, string) {
		t.Helper()
		rec := postSettings(cfg, drive.NewPool(cfg), settingsPayload(cfg, overrides), "", "")
		var out saveResult
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatalf("decode save response: %v (%s)", err, rec.Body.String())
			}
		}
		return rec.Code, out, rec.Body.String()
	}

	t.Run("exact 2 PiB", func(t *testing.T) {
		resetAuthLimitersForTest()
		t.Setenv("ACCOUNT_STORAGE_CAP_BYTES", "2251799813685248") // 2 PiB = 2097152 GiB
		cfg := strongTestConfig(t)
		if got := cfg.SettingsSnapshot().AccountStorageCapBytes; got != 2251799813685248 {
			t.Fatalf("env cap = %d, want 2251799813685248", got)
		}

		// Untouched resubmit (what the panel sends for the
		// disabled field) and the same value spelled plainly:
		// neither is a discarded edit, neither is a change, and
		// no step-up is demanded.
		for name, overrides := range map[string]map[string]string{
			"untouched": {},
			"explicit":  {"account_storage_cap_gib": "2097152"},
		} {
			code, out, body := post(t, cfg, overrides)
			if code != http.StatusOK || len(out.ChangedFields) != 0 ||
				len(out.DiscardedFields) != 0 {
				t.Errorf("%s resubmit: got %d changed=%v discarded=%v (%s), want 200 with neither",
					name, code, out.ChangedFields, out.DiscardedFields, body)
			}
		}

		// A different value — over the limit, under it, invalid,
		// or empty — is still a discarded env-locked edit.
		for _, gib := range []string{"2097153", "13", "banana", ""} {
			code, out, body := post(t, cfg,
				map[string]string{"account_storage_cap_gib": gib})
			if code != http.StatusOK || len(out.ChangedFields) != 0 ||
				strings.Join(out.DiscardedFields, ",") != "account_storage_cap_bytes" {
				t.Errorf("cap %q: got %d changed=%v discarded=%v (%s), want discarded cap only",
					gib, code, out.ChangedFields, out.DiscardedFields, body)
			}
		}
		if got := cfg.SettingsSnapshot().AccountStorageCapBytes; got != 2251799813685248 {
			t.Errorf("env cap moved to %d", got)
		}
	})

	t.Run("odd byte count over 1 PiB", func(t *testing.T) {
		resetAuthLimitersForTest()
		// Not a whole number of GiB: the panel resubmits
		// String(bytes / 2^30) at full float precision.
		t.Setenv("ACCOUNT_STORAGE_CAP_BYTES", "2251799937142037")
		cfg := strongTestConfig(t)
		code, out, body := post(t, cfg, map[string]string{})
		if code != http.StatusOK || len(out.DiscardedFields) != 0 ||
			len(out.ChangedFields) != 0 {
			t.Errorf("untouched odd-cap resubmit: got %d changed=%v discarded=%v (%s)",
				code, out.ChangedFields, out.DiscardedFields, body)
		}
	})

	t.Run("not locked over limit still rejected", func(t *testing.T) {
		resetAuthLimitersForTest()
		cfg := strongTestConfig(t)
		code, _, body := post(t, cfg,
			map[string]string{"account_storage_cap_gib": "2097152"})
		if code != http.StatusBadRequest {
			t.Errorf("unlocked cap over 1 PiB: got %d (%s), want 400", code, body)
		}
	})
}

// Round 8 #5: step-up proof in headers carries the password as
// base64 of its UTF-8 bytes (X-Step-Up-Password-B64), so a
// non-ASCII admin password works on bodyless actions (backup
// export, account delete, OAuth connect) where a raw header value
// cannot carry it. The legacy raw header is no longer accepted
// (plaintext password in header logs); the body field keeps
// working; a malformed B64 value is a failed proof, not a missing
// one.
func TestStepUpPasswordB64Header(t *testing.T) {
	const nonASCIIPassword = "pässwörd-🔑-密码-€"
	cfg := configWithPassword(t, nonASCIIPassword)
	asciiCfg := strongTestConfig(t)

	run := func(cfg *config.Config, headers map[string]string, body map[string]string) (bool, int, string) {
		t.Helper()
		resetAuthLimitersForTest()
		req := httptest.NewRequest("DELETE", "/api/storage/accounts/a@example.com", nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		ok := verifyStepUp(cfg, rec, req, body, true)
		return ok, rec.Code, rec.Body.String()
	}
	b64 := func(s string) string {
		return base64.StdEncoding.EncodeToString([]byte(s))
	}

	// Correct non-ASCII password via the B64 header.
	if ok, code, body := run(cfg,
		map[string]string{"X-Step-Up-Password-B64": b64(nonASCIIPassword)}, nil); !ok {
		t.Errorf("B64 non-ASCII step-up: got %d (%s), want success", code, body)
	}
	// Unpadded / URL-safe spellings are accepted too.
	if ok, code, body := run(cfg, map[string]string{
		"X-Step-Up-Password-B64": base64.RawURLEncoding.EncodeToString([]byte(nonASCIIPassword)),
	}, nil); !ok {
		t.Errorf("B64 raw-url step-up: got %d (%s), want success", code, body)
	}
	// Body field still carries non-ASCII as before.
	if ok, code, body := run(cfg, nil,
		map[string]string{"step_up_password": nonASCIIPassword}); !ok {
		t.Errorf("body non-ASCII step-up: got %d (%s), want success", code, body)
	}
	// Legacy raw header is rejected (treated as no proof).
	if ok, code, body := run(asciiCfg,
		map[string]string{"X-Step-Up-Password": testAdminPassword}, nil); ok ||
		code != http.StatusForbidden || !strings.Contains(body, "step_up_required") {
		t.Errorf("raw header step-up: ok=%v got %d (%s), want 403 step_up_required", ok, code, body)
	}
	// B64 takes precedence over a stale raw header.
	if ok, code, body := run(cfg, map[string]string{
		"X-Step-Up-Password-B64": b64(nonASCIIPassword),
		"X-Step-Up-Password":     "wrong-password",
	}, nil); !ok {
		t.Errorf("B64 over raw step-up: got %d (%s), want success", code, body)
	}

	// Wrong password via B64: step_up_failed.
	if ok, code, body := run(cfg,
		map[string]string{"X-Step-Up-Password-B64": b64("wrong-password")}, nil); ok ||
		code != http.StatusForbidden || !strings.Contains(body, "step_up_failed") {
		t.Errorf("B64 wrong password: ok=%v got %d (%s), want 403 step_up_failed", ok, code, body)
	}
	// Malformed B64: a failed proof (counted), never a
	// step_up_required re-prompt loop — even next to a correct raw
	// header, since the B64 value is authoritative when present.
	for name, headers := range map[string]map[string]string{
		"malformed": {"X-Step-Up-Password-B64": "!!!not-base64!!!"},
		"malformed with raw": {
			"X-Step-Up-Password-B64": "!!!not-base64!!!",
			"X-Step-Up-Password":     testAdminPassword,
		},
	} {
		target := cfg
		if strings.Contains(name, "raw") {
			target = asciiCfg
		}
		if ok, code, body := run(target, headers, nil); ok ||
			code != http.StatusForbidden || !strings.Contains(body, "step_up_failed") ||
			strings.Contains(body, "step_up_required\":true") {
			t.Errorf("%s: ok=%v got %d (%s), want 403 step_up_failed", name, ok, code, body)
		}
	}
	// No proof at all is still step_up_required.
	if ok, code, body := run(cfg, nil, nil); ok ||
		code != http.StatusForbidden || !strings.Contains(body, "step_up_required") {
		t.Errorf("no proof: ok=%v got %d (%s), want 403 step_up_required", ok, code, body)
	}
}

// configWithPassword builds a strongTestConfig-shaped config whose
// admin password is the given one.
func configWithPassword(t *testing.T, password string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	hash, err := crypto.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oauth_config.json")
	content := fmt.Sprintf(`{"secret_key":"353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a","token_encryption_key":"368301c2b7276bc34a983b3db7737af6cf03bb8826bd6365ef02143560e51f91","root_folder_id":"abc","admin_username":"admin","admin_password_hash":%q}`, hash)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
