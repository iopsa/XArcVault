package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 8 #3: set-password rejects unknown single-dash flags (they
// used to be hashed as the password, so `-clear-totp` set that
// literal password and left TOTP enabled), an empty argument is an
// error instead of a prompt, and "--" terminates flag parsing so a
// password starting with "-" can be given at all.
func TestParseSetPasswordArgs(t *testing.T) {
	for _, tc := range []struct {
		args        []string
		wantErr     string // substring; empty means success
		wantHelp    bool
		wantPass    string
		wantHasPass bool
		wantTOTP    bool
		wantSecret  bool
	}{
		{args: nil},
		{args: []string{"hunter2hunter2"}, wantPass: "hunter2hunter2", wantHasPass: true},
		{args: []string{"--clear-totp", "hunter2hunter2"},
			wantPass: "hunter2hunter2", wantHasPass: true, wantTOTP: true},
		{args: []string{"hunter2hunter2", "--clear-client-secret"},
			wantPass: "hunter2hunter2", wantHasPass: true, wantSecret: true},
		{args: []string{"--clear-totp", "--clear-client-secret"},
			wantTOTP: true, wantSecret: true},
		{args: []string{"--help"}, wantHelp: true},
		{args: []string{"-h"}, wantHelp: true},
		// Unknown flags, double- and single-dash alike.
		{args: []string{"--bogus"}, wantErr: "Unknown flag"},
		{args: []string{"-clear-totp", "hunter2hunter2"}, wantErr: "Unknown flag"},
		{args: []string{"-x"}, wantErr: "Unknown flag"},
		{args: []string{"-"}, wantErr: "Unknown flag"},
		{args: []string{"-hunter2hunter2"}, wantErr: "Unknown flag"},
		{args: []string{"hunter2hunter2", "-clear-totp"}, wantErr: "Unknown flag"},
		// Empty argument: error, never a prompt — with or without
		// flags / terminator around it.
		{args: []string{""}, wantErr: "Empty password argument"},
		{args: []string{"--clear-totp", ""}, wantErr: "Empty password argument"},
		{args: []string{"--", ""}, wantErr: "Empty password argument"},
		// "--" terminator: everything after it is positional, so
		// dash-leading passwords (including flag spellings) work.
		{args: []string{"--", "--my-password"}, wantPass: "--my-password", wantHasPass: true},
		{args: []string{"--", "-my-password"}, wantPass: "-my-password", wantHasPass: true},
		{args: []string{"--clear-totp", "--", "--clear-totp"},
			wantPass: "--clear-totp", wantHasPass: true, wantTOTP: true},
		{args: []string{"--", "--help-me-please"}, wantPass: "--help-me-please", wantHasPass: true},
		// A bare terminator still prompts (no password argument).
		{args: []string{"--"}},
		{args: []string{"--clear-totp", "--"}, wantTOTP: true},
		// Too many positionals, terminator or not.
		{args: []string{"one-password", "two-password"}, wantErr: "Too many arguments"},
		{args: []string{"--", "one-password", "two-password"}, wantErr: "Too many arguments"},
		{args: []string{"one-password", "--", "two-password"}, wantErr: "Too many arguments"},
	} {
		got, err := parseSetPasswordArgs(tc.args)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("parseSetPasswordArgs(%q) error = %v, want containing %q",
					tc.args, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseSetPasswordArgs(%q) error: %v", tc.args, err)
			continue
		}
		if got.help != tc.wantHelp || got.hasPassword != tc.wantHasPass ||
			got.password != tc.wantPass || got.clearTOTP != tc.wantTOTP ||
			got.clearClientSecret != tc.wantSecret {
			t.Errorf("parseSetPasswordArgs(%q) = %+v, want help=%v hasPassword=%v password=%q clearTOTP=%v clearClientSecret=%v",
				tc.args, got, tc.wantHelp, tc.wantHasPass, tc.wantPass, tc.wantTOTP, tc.wantSecret)
		}
	}
	if !strings.Contains(usageText, "[--] [password]") ||
		!strings.Contains(setPasswordUsage, "[--] [password]") {
		t.Errorf("usage texts do not document the -- terminator:\n%s\n%s",
			usageText, setPasswordUsage)
	}
}

// Round 8 #5+#6 (frontend half): bodyless step-up sends the
// password base64-of-UTF-8 in X-Step-Up-Password-B64 (never a raw
// header value a non-ASCII password cannot survive), and the backup
// import handler surfaces the response warnings array instead of
// dropping it behind the success toast. No JS test harness, so pin
// the wiring like the round 7 frontend test.
func TestStepUpB64AndBackupWarningsFrontendWiring(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "static", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(raw)
	for _, want := range []string{
		"function encodeStepUpPasswordB64(password)",
		"new TextEncoder().encode(password)",
		"return btoa(binary);",
		`opts.headers["X-Step-Up-Password-B64"]`,
		"encodeStepUpPasswordB64(stepUp.step_up_password)",
		"Array.isArray(data.warnings)",
		// Round 9: warnings render as a toast list (items), not a
		// single joined blob that could overflow the viewport.
		"{ items: warnings, persist: longWarnings }",
		`"Backup import warning"`,
		`title + "s (" + warnings.length + ")"`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
	// The raw header must not be assigned the password anywhere:
	// that is the non-ASCII breakage being fixed.
	if strings.Contains(js, `headers["X-Step-Up-Password"]`) {
		t.Error("app.js still sends the raw X-Step-Up-Password header")
	}
	// Warnings are shown after a successful import, not only on
	// error: the warnings toast sits between the success toast and
	// the directory reload in handleBackupImport.
	success := strings.Index(js, `toast(data.message || "Backup restored. Sign in again.");`)
	warnings := strings.Index(js[success:], "showBackupWarningsToast(\"Backup import warning\"")
	if success == -1 || warnings == -1 {
		t.Error("backup import warnings are not shown after the success toast")
	}
}
