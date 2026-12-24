package handlers

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
)

// Round 15 (Medium, server half): the panel now imports by sending
// the backup file's raw bytes as the request body with step-up
// proof only in headers (X-Step-Up-Password-B64 / X-Step-Up-Totp),
// instead of a parsed-and-re-stringified object with step_up_*
// fields merged in. Pin that exact shape end to end: a raw valid
// backup imports on header proof alone, missing/wrong proof is
// the usual step_up_required / step_up_failed the panel prompts
// and retries on, and the round-14 raw-key check still sees (and
// refuses) duplicate and invalid-UTF-8 keys in the raw bytes.
func TestImportBackupRawBodyHeaderStepUp(t *testing.T) {
	b64Password := base64.StdEncoding.EncodeToString([]byte(testAdminPassword))

	importRaw := func(t *testing.T, body string, headers map[string]string) (*httptest.ResponseRecorder, string) {
		t.Helper()
		resetAuthLimitersForTest()
		cfg := strongTestConfig(t)
		pool := drive.NewPool(cfg)
		req := httptest.NewRequest("POST", "/api/admin/backup", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		ImportBackup(cfg, pool).ServeHTTP(rec, req)
		return rec, cfg.SecretKey()
	}

	valid := validBackupJSON(t, nil, "")
	if strings.Contains(valid, "step_up_") {
		t.Fatalf("fixture unexpectedly carries step-up fields: %s", valid)
	}

	t.Run("no proof prompts", func(t *testing.T) {
		rec, secret := importRaw(t, valid, nil)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
			t.Fatalf("import without proof: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
		}
		if secret != "353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a" {
			t.Fatalf("live secret changed without proof: %q", secret)
		}
	})

	t.Run("b64 password header imports raw body", func(t *testing.T) {
		rec, secret := importRaw(t, valid, map[string]string{
			"X-Step-Up-Password-B64": b64Password,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("import with B64 header: got %d (%s), want 200", rec.Code, rec.Body.String())
		}
		if secret != "48eda9d02f517a33dca485c2809bd6bf6d2b72dc612a3e6d68ad9f0c6a092291" {
			t.Fatalf("restored secret = %q, want the backup's", secret)
		}
	})

	t.Run("wrong b64 password fails", func(t *testing.T) {
		rec, secret := importRaw(t, valid, map[string]string{
			"X-Step-Up-Password-B64": base64.StdEncoding.EncodeToString([]byte("wrong-password")),
		})
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_failed") {
			t.Fatalf("import with wrong B64 password: got %d (%s), want 403 step_up_failed", rec.Code, rec.Body.String())
		}
		if secret != "353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a" {
			t.Fatalf("live secret changed on failed proof: %q", secret)
		}
	})

	t.Run("both factor headers import raw body", func(t *testing.T) {
		resetAuthLimitersForTest()
		cfg := strongTestConfig(t)
		pool := drive.NewPool(cfg)
		secret := enableTOTPForTest(t, cfg)
		code, err := crypto.TOTPCode(secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		// TOTP alone no longer suffices (both factors required);
		// the prompt does not consume the code.
		req := httptest.NewRequest("POST", "/api/admin/backup", strings.NewReader(valid))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Step-Up-Totp", code)
		rec := httptest.NewRecorder()
		ImportBackup(cfg, pool).ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden ||
			!strings.Contains(rec.Body.String(), "step_up_required") {
			t.Fatalf("import TOTP-only: got %d (%s), want 403 step_up_required", rec.Code, rec.Body.String())
		}
		req = httptest.NewRequest("POST", "/api/admin/backup", strings.NewReader(valid))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Step-Up-Password-B64", b64Password)
		req.Header.Set("X-Step-Up-Totp", code)
		rec = httptest.NewRecorder()
		ImportBackup(cfg, pool).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("import with both factor headers: got %d (%s), want 200", rec.Code, rec.Body.String())
		}
	})

	// The raw bytes reach the round-14 raw-key check unaltered:
	// the duplicate/invalid-UTF-8 spellings the old parse-and-
	// restringify panel path collapsed are refused clearly.
	t.Run("duplicate key refused", func(t *testing.T) {
		body := strings.TrimSuffix(valid, "}") + `,"version":1}`
		rec, secret := importRaw(t, body, map[string]string{
			"X-Step-Up-Password-B64": b64Password,
		})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "duplicated") ||
			!strings.Contains(rec.Body.String(), "import again") {
			t.Fatalf("duplicate-key import: got %d (%s), want 400 duplicated/import again", rec.Code, rec.Body.String())
		}
		if secret != "353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a" {
			t.Fatalf("live secret changed by refused import: %q", secret)
		}
	})

	t.Run("invalid utf8 key refused", func(t *testing.T) {
		body := validBackupJSON(t, nil, "{\"a\xff@example.com\":{}}")
		rec, secret := importRaw(t, body, map[string]string{
			"X-Step-Up-Password-B64": b64Password,
		})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "not valid UTF-8") ||
			!strings.Contains(rec.Body.String(), "import again") {
			t.Fatalf("invalid-UTF-8-key import: got %d (%s), want 400 not valid UTF-8/import again", rec.Code, rec.Body.String())
		}
		if secret != "353570638a25a4f7649ea7ccdd726bfd89140c74caf17b65251467a1f7e39f0a" {
			t.Fatalf("live secret changed by refused import: %q", secret)
		}
	})
}
