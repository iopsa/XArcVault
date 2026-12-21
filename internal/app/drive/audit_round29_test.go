package drive

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 29 (Low) #3: log injection/bloat through raw
// file-derived keys and emails. Round 28 escaped the
// invalid-key pool skip (safeKeyForLog), but undecryptable
// token records — which Load hits first — logged the raw
// store key concatenated, and the service-account template /
// unusable-email skips logged the raw client_email (%s /
// uncapped %q, up to the 64 KiB SA file cap). A hand-edited
// or restored file could forge log lines with embedded
// newlines or bloat the log with a multi-KiB key. All such
// sites (plus the credentials-dir filename in the SA load
// logs) now render through safeKeyForLog: %q-escaped and
// capped, still naming the value to fix.

func round29CaptureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	oldOut := log.Writer()
	log.SetOutput(&buf)
	fn()
	log.SetOutput(oldOut)
	return buf.String()
}

func round29AssertSafeLog(t *testing.T, logs, wantFragment string) {
	t.Helper()
	if !strings.Contains(logs, wantFragment) {
		t.Errorf("log lacks %q:\n%s", wantFragment, logs)
	}
	// Round 37: the raw value never reaches the log at all —
	// only a hash ref — so no forged fragment in any form.
	if strings.Contains(logs, "FORGED") {
		t.Errorf("log carries the raw forged value:\n%s", logs)
	}
	if !strings.Contains(logs, "ref:") {
		t.Errorf("log does not carry a redacted ref:\n%s", logs)
	}
	for _, line := range strings.Split(strings.TrimRight(logs, "\n"), "\n") {
		if len(line) > 600 {
			t.Errorf("log line bloated (%d chars): %.80q...", len(line), line)
		}
	}
}

func TestUndecryptableTokenKeyLoggedSafely(t *testing.T) {
	p, tokensPath := ownPool(t)
	longKey := "a\nFORGED" + strings.Repeat("x", 5000) + "@example.com"
	store, err := json.Marshal(map[string]TokenRecord{
		"evil\nFORGED@example.com": {Token: "enc:v1:garbage"},
		longKey:                    {Token: "enc:v1:garbage"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokensPath, store, 0o600); err != nil {
		t.Fatal(err)
	}

	// ReadTokens path (readTokensLocked).
	logs := round29CaptureLog(t, func() { p.ReadTokens() })
	round29AssertSafeLog(t, logs, "Skipping account")
	if strings.Contains(logs, "chars total") || !strings.Contains(logs, "ref:") {
		t.Errorf("long key not rendered as ref without length:\n%s", logs)
	}

	// MutateTokens path (mutateTokensLockedEx) logs the same
	// skip before the mutator runs.
	logs = round29CaptureLog(t, func() {
		if err := p.MutateTokens(func(data map[string]TokenRecord) error {
			data["b@example.com"] = TokenRecord{RefreshToken: "refresh-b"}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
	round29AssertSafeLog(t, logs, "Skipping account")
	if strings.Contains(logs, "chars total") || !strings.Contains(logs, "ref:") {
		t.Errorf("long key not rendered as ref without length:\n%s", logs)
	}
}

func TestServiceAccountEmailAndFilenameLoggedSafely(t *testing.T) {
	p, _ := ownPool(t)
	dir := t.TempDir()
	longEmail := "a\nFORGED" + strings.Repeat("x", 5000) + "@example.com"
	writeSA := func(name string, fields map[string]string) string {
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	// Template/empty SA: raw client_email was logged with %s.
	templatePath := writeSA("template.json", map[string]string{
		"type":         "service_account",
		"private_key":  "",
		"client_email": longEmail,
	})
	logs := round29CaptureLog(t, func() {
		if svc, email, _ := p.loadServiceAccount(context.Background(), templatePath); svc != nil || email != "" {
			t.Errorf("template SA pooled: %v %q", svc, email)
		}
	})
	round29AssertSafeLog(t, logs, "Skipping template/empty service account")
	if strings.Contains(logs, "chars total") || !strings.Contains(logs, "ref:") {
		t.Errorf("long client_email not rendered as ref without length:\n%s", logs)
	}

	// Unusable client_email: was logged with uncapped %q, and
	// the filename itself can carry a newline on disk.
	unusablePath := writeSA("evil\nFORGED.json", map[string]string{
		"type":         "service_account",
		"private_key":  "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n",
		"client_email": longEmail,
	})
	logs = round29CaptureLog(t, func() {
		if svc, email, _ := p.loadServiceAccount(context.Background(), unusablePath); svc != nil || email != "" {
			t.Errorf("unusable SA pooled: %v %q", svc, email)
		}
	})
	round29AssertSafeLog(t, logs, "is not a usable email address")
	if strings.Contains(logs, "chars total") || !strings.Contains(logs, "ref:") {
		t.Errorf("long client_email not rendered as ref without length:\n%s", logs)
	}
}
