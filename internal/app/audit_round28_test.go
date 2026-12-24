package app

import "testing"

// Round 28 (Low): CONFIG_PATH was the one path env still trimmed
// with TrimSpace only — a FEFF-only value resolved to a file
// literally named U+FEFF and silently minted a fresh config
// there, orphaning the real config and its tokens. It now goes
// through config.TrimIdentifier like BASE_DIR/CREDENTIALS_DIR/
// UPLOAD_TMP_DIR: FEFF-only counts as unset, FEFF padding trims.
func TestConfigPathFromEnvFEFF(t *testing.T) {
	for _, tc := range []struct{ env, want string }{
		{"\uFEFF", "oauth_config.json"},
		{" \uFEFF ", "oauth_config.json"},
		{"\uFEFF\uFEFF", "oauth_config.json"},
		{"\uFEFF/srv/drivestash/oauth_config.json\uFEFF", "/srv/drivestash/oauth_config.json"},
		{" \uFEFFrelative/config.json\uFEFF ", "relative/config.json"},
	} {
		t.Setenv("CONFIG_PATH", tc.env)
		if got := configPathFromEnv(); got != tc.want {
			t.Errorf("CONFIG_PATH=%q: got %q, want %q", tc.env, got, tc.want)
		}
	}
}
