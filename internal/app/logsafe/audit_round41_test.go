package logsafe

import (
	"strings"
	"testing"
)

// Round 41 low: SafeText covers relative paths, Windows
// paths, bare hosts, and space/unicode paths.
func TestRound41SafeText(t *testing.T) {
	cases := []struct{ raw, leak string }{
		{"open credentials/oauth_tokens.json: denied", "credentials/oauth_tokens.json"},
		{"reading ./private/oauth_config.json failed", "private/oauth_config.json"},
		{"reading ../secrets/token.json failed", "secrets/token.json"},
		{"open C:\\Users\\admin\\oauth_config.json: denied", "Users"},
		{"open \\\\fileserver\\share\\config.json: denied", "fileserver"},
		{"panel at vault.example.net:3098 refused", "vault.example.net"},
		{"host panel.example.org unreachable", "panel.example.org"},
		{"open /srv/my folder/oauth_config.json: denied", "my folder"},
		{"open /srv/café-données/oauth_config.json: denied", "café"},
	}
	for _, tc := range cases {
		got := SafeText(tc.raw)
		if strings.Contains(got, tc.leak) {
			t.Errorf("SafeText(%q) leaks %q: %q", tc.raw, tc.leak, got)
		}
		if !strings.Contains(got, "ref:") {
			t.Errorf("SafeText(%q) has no ref: %q", tc.raw, got)
		}
	}
	// Prose and bare fixed filenames survive.
	prose := SafeText("restore oauth_config.json / oauth_tokens.json from .bak copies; login/logout and/or v1.5.5 notes in README.md")
	for _, want := range []string{"oauth_config.json", "oauth_tokens.json",
		"login/logout", "and/or", "v1.5.5", "README.md"} {
		if !strings.Contains(prose, want) {
			t.Errorf("SafeText mangled prose, missing %q: %q", want, prose)
		}
	}
}
