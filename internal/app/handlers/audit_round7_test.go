package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"drivestash/internal/app/drive"
)

// Round 7 #1: edits to env-locked settings are discarded and
// reported, but never count as a change — no step-up demanded, no
// changed_fields entry, no settings_updated audit line — and an
// invalid discarded value does not fail the save. A real change
// alongside still requires step-up and audits only itself.
func TestSettingsEnvLockedEditsDiscardedNotChanged(t *testing.T) {
	resetAuthLimitersForTest()
	t.Setenv("BACKEND_URL", "https://api.example.com")
	t.Setenv("AUTH_URL", "https://auth.example.com")
	t.Setenv("ADMIN_DOMAIN_ONLY", "true")
	t.Setenv("ACCOUNT_STORAGE_CAP_BYTES", "13958643712") // 13 GiB
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)

	type saveResult struct {
		ChangedFields   []string `json:"changed_fields"`
		DiscardedFields []string `json:"discarded_env_locked_fields"`
		EnvLocked       []string `json:"env_locked"`
	}
	post := func(overrides map[string]string, stepUp string) (int, saveResult, string) {
		t.Helper()
		rec := postSettings(cfg, pool, settingsPayload(cfg, overrides), stepUp, "")
		var out saveResult
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatalf("decode save response: %v (%s)", err, rec.Body.String())
			}
		}
		return rec.Code, out, rec.Body.String()
	}
	lockedEdits := map[string]string{
		"backend_url":             "https://other.example.com",
		"auth_url":                "https://other-auth.example.com",
		"admin_domain_only":       "false",
		"account_storage_cap_gib": "99",
	}
	wantDiscarded := "account_storage_cap_bytes,admin_domain_only,backend_url,auth_url"

	// GET advertises every env-locked field for the panel to disable.
	rec := httptest.NewRecorder()
	GetSettings(cfg).ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/settings", nil))
	for _, key := range []string{"backend_url", "auth_url", "admin_domain_only", "account_storage_cap_bytes"} {
		if !strings.Contains(rec.Body.String(), `"`+key+`"`) {
			t.Fatalf("GET settings env_locked missing %q: %s", key, rec.Body.String())
		}
	}

	// Only env-locked edits, no step-up: succeeds as a no-change save.
	code, out, body := post(lockedEdits, "")
	if code != http.StatusOK {
		t.Fatalf("env-locked-only save without step-up: got %d (%s), want 200", code, body)
	}
	if len(out.ChangedFields) != 0 {
		t.Fatalf("changed_fields = %v, want [] for discarded edits", out.ChangedFields)
	}
	if strings.Join(out.DiscardedFields, ",") != wantDiscarded {
		t.Fatalf("discarded_env_locked_fields = %v, want [%s]", out.DiscardedFields, wantDiscarded)
	}
	s := cfg.SettingsSnapshot()
	if s.BackendURL != "https://api.example.com" || s.AuthURL != "https://auth.example.com" ||
		!s.AdminDomainOnly || s.AccountStorageCapBytes != 13958643712 {
		t.Fatalf("env-locked values moved: %+v", s)
	}

	// Invalid discarded values likewise neither fail nor count.
	code, out, body = post(map[string]string{
		"backend_url":             "not a url",
		"auth_url":                "ftp://example.com",
		"admin_domain_only":       "maybe",
		"account_storage_cap_gib": "banana",
	}, "")
	if code != http.StatusOK || strings.Join(out.DiscardedFields, ",") != wantDiscarded ||
		len(out.ChangedFields) != 0 {
		t.Fatalf("invalid env-locked save: got %d changed=%v discarded=%v (%s)",
			code, out.ChangedFields, out.DiscardedFields, body)
	}

	// Exact resubmit of the env values is not a discard.
	code, out, body = post(map[string]string{}, "")
	if code != http.StatusOK || len(out.DiscardedFields) != 0 || len(out.ChangedFields) != 0 {
		t.Fatalf("no-change save: got %d changed=%v discarded=%v (%s)",
			code, out.ChangedFields, out.DiscardedFields, body)
	}

	// None of the above wrote a settings_updated audit entry.
	if raw, err := os.ReadFile(filepath.Join(cfg.CredentialsDir(), "audit.log")); err == nil &&
		strings.Contains(string(raw), "settings_updated") {
		t.Fatalf("discarded env-locked edits were audit-logged as a change:\n%s", raw)
	}

	// A real change next to a discarded edit still requires step-up,
	// and then audits/reports only the real change.
	mixed := map[string]string{"primary_download_account": "a@example.com"}
	for k, v := range lockedEdits {
		mixed[k] = v
	}
	if code, _, body := post(mixed, ""); code != http.StatusForbidden ||
		!strings.Contains(body, "step_up_required") {
		t.Fatalf("mixed save without step-up: got %d (%s), want 403 step_up_required", code, body)
	}
	code, out, body = post(mixed, testAdminPassword)
	if code != http.StatusOK {
		t.Fatalf("mixed save with step-up: got %d (%s)", code, body)
	}
	if strings.Join(out.ChangedFields, ",") != "primary_download_account" {
		t.Fatalf("changed_fields = %v, want [primary_download_account]", out.ChangedFields)
	}
	if strings.Join(out.DiscardedFields, ",") != wantDiscarded {
		t.Fatalf("discarded_env_locked_fields = %v, want [%s]", out.DiscardedFields, wantDiscarded)
	}
	raw, err := os.ReadFile(filepath.Join(cfg.CredentialsDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, "settings_updated") &&
			(!strings.Contains(line, "primary_download_account") ||
				strings.Contains(line, "backend_url")) {
			t.Fatalf("settings_updated audit line wrong: %q", line)
		}
	}
}
