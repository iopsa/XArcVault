package config

import (
	"bytes"
	"encoding/json"
	"log"
	"strings"
	"testing"
)

// Round 29 (Low) #1, app side: canonicalBindAddr (net.ParseIP)
// canonicalizes every all-zero BIND_ADDR spelling to the
// unspecified address — the Docker healthcheck must probe
// loopback for exactly these spellings (its matrix is in the
// app package's audit_round29_unix_test.go), and must not
// treat the non-wildcards below as wildcards.
func TestCanonicalBindAddrWildcardSpellings(t *testing.T) {
	for bind, want := range map[string]string{
		"0.0.0.0":                "0.0.0.0",
		"::ffff:0.0.0.0":         "0.0.0.0",
		"::FFFF:0.0.0.0":         "0.0.0.0",
		"[::ffff:0.0.0.0]":       "0.0.0.0",
		"0:0:0:0:0:ffff:0:0":     "0.0.0.0",
		"0:0:0:0:0:ffff:0.0.0.0": "0.0.0.0",
		"::ffff:0:0":             "0.0.0.0",
		"0::ffff:0:0":            "0.0.0.0",
		"0:0:0:0:0:ffff::":       "0.0.0.0",
		"::":                     "::",
		"::0":                    "::",
		"0::":                    "::",
		"0::0":                   "::",
		"0000::":                 "::",
		"::0000":                 "::",
		"[0::0]":                 "::",
		"0:0:0:0:0:0:0:0":        "::",
		"0000:0000:0000:0000:0000:0000:0000:0000": "::",
		"::0.0.0.0":           "::",
		"0::0.0.0.0":          "::",
		"0:0:0:0:0:0:0.0.0.0": "::",
		// Non-wildcards keep their own canonical form.
		"127.0.0.1":        "127.0.0.1",
		"::1":              "::1",
		"0.0.0.1":          "0.0.0.1",
		"::ffff:127.0.0.1": "127.0.0.1",
		"192.168.1.5":      "192.168.1.5",
		"fe80::1":          "fe80::1",
		"fe80::":           "fe80::",
		"1::":              "1::",
		"ffff::":           "ffff::",
		"::ffff":           "::ffff",
		"::ffff:0":         "::ffff:0",
	} {
		got, err := canonicalBindAddr(bind)
		if err != nil || got != want {
			t.Errorf("canonicalBindAddr(%q) = %q, %v; want %q", bind, got, err, want)
		}
	}
	// Spellings ParseIP rejects stay rejected (the healthcheck
	// probes them literally, so the check still fails).
	for _, bind := range []string{
		"0:0:0:0:ffff:0:0", "00000::", "0:0:0:0:0:0:0:0:0",
	} {
		if got, err := canonicalBindAddr(bind); err == nil {
			t.Errorf("canonicalBindAddr(%q) = %q, want error", bind, got)
		}
	}
}

// Round 29 (Low) #3, config side: migration warnings quote
// file-derived values with %q (escaped, but a hand-edited
// primary_download_account can be arbitrarily long), so
// warnf caps the message — neither the log line nor the
// stored warning can be bloated by one huge value, and an
// embedded newline stays escaped.
func TestWarnfCapsQuotedFileValues(t *testing.T) {
	primary := strings.Repeat("a", 5000) + "\nFORGED"
	content, err := json.Marshal(map[string]string{
		"secret_key":               "test-secret-key-0123456789abcdef",
		"token_encryption_key":     "test-token-key-0123456789abcdef0",
		"primary_download_account": primary,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := writeConfig(t, string(content))

	var logBuf bytes.Buffer
	oldOut := log.Writer()
	log.SetOutput(&logBuf)
	cfg, err := Load(path)
	log.SetOutput(oldOut)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PrimaryDownloadAccount() != "" {
		t.Errorf("primary = %q..., want cleared", cfg.PrimaryDownloadAccount()[:min(20, len(cfg.PrimaryDownloadAccount()))])
	}
	found := false
	for _, w := range cfg.Warnings() {
		if strings.Contains(w, "primary_download_account") {
			found = true
			// Round 4: warnings never quote the stored value at
			// all (they are served to plain sessions), so the
			// warning is short and value-free.
			if len(w) > 200 || !strings.Contains(w, "value redacted") {
				t.Errorf("warning not redacted (%d chars): %.80q...", len(w), w)
			}
		}
		if strings.Contains(w, "\nFORGED") {
			t.Errorf("warning carries a raw forged line: %q", w)
		}
	}
	if !found {
		t.Errorf("no primary_download_account warning in %v", cfg.Warnings())
	}
	if logs := logBuf.String(); strings.Contains(logs, "\nFORGED") || len(logs) > 2000 {
		t.Errorf("log bloated or forged (%d chars): %.200q...", len(logs), logs)
	}
}
