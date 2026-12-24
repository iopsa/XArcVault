package logsafe

import (
	"strings"
	"testing"
)

// Round 42 low: SafeText covers token key=value pairs,
// IP literals, filenames with extensions, and
// extensionless relative paths, while fixed app
// filenames and plain prose survive.
func TestRound42SafeText(t *testing.T) {
	cases := []struct{ raw, leak string }{
		{"refresh_token=1//0gSecretValueHere failed", "1//0gSecretValueHere"},
		{"client_secret: GOCSPX-secretvalue rejected", "GOCSPX-secretvalue"},
		{`password="hunter2hunter2" invalid`, "hunter2hunter2"},
		{"api_key=AIzaSySecretKeyValue quota", "AIzaSySecretKeyValue"},
		{"Authorization: Bearer ya29.SecretTokenValue expired", "ya29.SecretTokenValue"},
		{"bearer abcdefgh12345678 rejected", "abcdefgh12345678"},
		{"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart bad", "eyJhbGciOiJIUzI1NiJ9"},
		{"listen tcp 103.172.1.70:3098: bind: address in use", "103.172.1.70"},
		{"dial 192.168.1.1 refused", "192.168.1.1"},
		{"listen tcp [2001:db8::1]:3098: bind failed", "2001:db8"},
		{"peer fe80::1ff:fe23:4567 unreachable", "fe80::1ff"},
		{"open laporan-keuangan.xlsx: denied", "laporan-keuangan"},
		{"open my_secret_file.txt: denied", "my_secret_file"},
		{"backup archive.tar.gz corrupt", "archive.tar"},
		{"reading credentials/oauth failed", "credentials/oauth"},
		{"reading data/backup/tokens failed", "data/backup/tokens"},
		{"reading ./secrets failed", "./secrets"},
		{"reading ../private failed", "../private"},
		{"reading private/keys failed", "private/keys"},
		{"open my folder/config.json: denied", "my folder"},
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
	// The secret key name stays readable.
	if got := SafeText("refresh_token=abc123secret failed"); !strings.HasPrefix(got, "refresh_token=ref:") {
		t.Errorf("secret KV key not preserved: %q", got)
	}
	// Fixed filenames, versions, clock times and plain
	// prose survive.
	prose := SafeText("restore oauth_config.json / oauth_tokens.json from .bak copies; login/logout and/or v1.5.5 notes in README.md at 12:34:56")
	for _, want := range []string{"oauth_config.json", "oauth_tokens.json",
		"login/logout", "and/or", "v1.5.5", "README.md", "12:34:56"} {
		if !strings.Contains(prose, want) {
			t.Errorf("SafeText mangled prose, missing %q: %q", want, prose)
		}
	}
}
