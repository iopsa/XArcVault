package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 7 #4: only no arguments (serve) and set-password start
// anything; --help/-h and --version stand alone, and every other
// argument — typo'd subcommand, unknown flag, trailing junk after
// --help/--version — is a usage error instead of a silent server
// start. Run maps the error to stderr + exit 2, help to stdout +
// exit 0, and version to "drivestash <Version>".
func TestParseCLI(t *testing.T) {
	for _, tc := range []struct {
		args       []string
		wantAction cliAction
		wantRest   string // joined remainder, set-password only
		wantErr    bool
	}{
		{args: nil, wantAction: cliServe},
		{args: []string{"set-password"}, wantAction: cliSetPassword},
		{args: []string{"set-password", "--clear-totp", "hunter2hunter2"},
			wantAction: cliSetPassword, wantRest: "--clear-totp hunter2hunter2"},
		{args: []string{"--help"}, wantAction: cliHelp},
		{args: []string{"-h"}, wantAction: cliHelp},
		{args: []string{"--version"}, wantAction: cliVersion},
		{args: []string{"set-passwrod"}, wantErr: true},
		{args: []string{"serve"}, wantErr: true},
		{args: []string{"--bogus"}, wantErr: true},
		{args: []string{"-v"}, wantErr: true},
		{args: []string{"help"}, wantErr: true},
		{args: []string{"version"}, wantErr: true},
		{args: []string{"--help", "extra"}, wantErr: true},
		{args: []string{"-h", "set-password"}, wantErr: true},
		{args: []string{"--version", "extra"}, wantErr: true},
		{args: []string{""}, wantErr: true},
	} {
		action, rest, err := parseCLI(tc.args)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseCLI(%q) = action %v, want usage error", tc.args, action)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseCLI(%q) error: %v", tc.args, err)
			continue
		}
		if action != tc.wantAction {
			t.Errorf("parseCLI(%q) action = %v, want %v", tc.args, action, tc.wantAction)
		}
		if strings.Join(rest, " ") != tc.wantRest {
			t.Errorf("parseCLI(%q) rest = %q, want %q", tc.args, rest, tc.wantRest)
		}
	}
	for _, want := range []string{"Usage: drivestash", "set-password", "--help", "--version"} {
		if !strings.Contains(usageText, want) {
			t.Errorf("usageText missing %q", want)
		}
	}
}

// Round 7 #1 (frontend half): the settings panel disables and labels
// env-locked fields from the GET payload's env_locked list and warns
// about discarded_env_locked_fields on save. There is no JS test
// harness, so pin the wiring: every field/note id the JS map names
// exists in the HTML, and the load/save paths actually call it.
func TestEnvLockedSettingsFrontendWiring(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "static", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	js, html := read("app.js"), read("index.html")
	for _, id := range []string{
		"setting-cap-gib", "env-locked-account-storage-cap",
		"setting-admin-domain-only", "env-locked-admin-domain-only",
		"setting-backend-url", "env-locked-backend-url",
		"setting-auth-url", "env-locked-auth-url",
	} {
		if !strings.Contains(js, `"`+id+`"`) {
			t.Errorf("app.js does not reference #%s", id)
		}
		if !strings.Contains(html, `id="`+id+`"`) {
			t.Errorf("index.html missing #%s", id)
		}
	}
	for _, want := range []string{
		"applyEnvLockedSettings(data.env_locked)",
		"data.discarded_env_locked_fields",
		"input.disabled = isLocked",
		"set by environment variable, so that edit was discarded",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
	for _, envVar := range []string{
		"ACCOUNT_STORAGE_CAP_BYTES", "ADMIN_DOMAIN_ONLY", "BACKEND_URL", "AUTH_URL",
	} {
		if !strings.Contains(html, envVar+" environment variable") {
			t.Errorf("index.html env-locked note missing %s", envVar)
		}
	}
}
