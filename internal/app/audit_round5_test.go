package app

import "testing"

// Round 5 #2: CONFIG_PATH is trimmed, and whitespace-only (or
// empty) counts as unset, like the other path envs.
func TestConfigPathFromEnvTrimmed(t *testing.T) {
	for _, tc := range []struct{ env, want string }{
		{"", "oauth_config.json"},
		{"   ", "oauth_config.json"},
		{"\t \n", "oauth_config.json"},
		{"/srv/drivestash/oauth_config.json", "/srv/drivestash/oauth_config.json"},
		{"  /srv/drivestash/oauth_config.json\t", "/srv/drivestash/oauth_config.json"},
		{" relative/config.json ", "relative/config.json"},
	} {
		t.Setenv("CONFIG_PATH", tc.env)
		if got := configPathFromEnv(); got != tc.want {
			t.Errorf("CONFIG_PATH=%q: got %q, want %q", tc.env, got, tc.want)
		}
	}
}
