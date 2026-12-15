//go:build !windows

package app

import (
	"strings"
	"testing"
)

// Round 28 (Low): the Docker HEALTHCHECK canonicalizes PORT /
// BIND_ADDR like the app — which now strips U+FEFF padding
// (config.TrimIdentifier) — so its trim set carries the FEFF
// UTF-8 bytes too. A BOM-padded or FEFF-only PORT/BIND_ADDR
// probes exactly what the app serves; internal FEFF still
// fails the check instead of probing a nonsense URL.
func TestDockerHealthcheckFEFF(t *testing.T) {
	healthcheck, stubDir := dockerHealthcheckForTest(t)
	for _, tc := range []struct {
		env     map[string]string
		wantURL string
	}{
		{map[string]string{"PORT": "\uFEFF3098\uFEFF"},
			"http://127.0.0.1:3098/api/health"},
		{map[string]string{"PORT": " \uFEFF 3100 \uFEFF "},
			"http://127.0.0.1:3100/api/health"},
		{map[string]string{"PORT": "\uFEFF"},
			"http://127.0.0.1:3098/api/health"},
		{map[string]string{"BIND_ADDR": "\uFEFF::1\uFEFF"},
			"http://[::1]:3098/api/health"},
		{map[string]string{"BIND_ADDR": " \uFEFF "},
			"http://127.0.0.1:3098/api/health"},
	} {
		out, runErr := runHealthcheck(t, healthcheck, stubDir, tc.env)
		if runErr != nil || !strings.Contains(out, tc.wantURL) {
			t.Errorf("env %q: probed %q (err %v), want %s",
				tc.env, strings.TrimSpace(out), runErr, tc.wantURL)
		}
	}
	for _, env := range []map[string]string{
		{"PORT": "30\uFEFF98"},
		{"BIND_ADDR": "127.0.0.\uFEFF1"},
	} {
		if out, runErr := runHealthcheck(t, healthcheck, stubDir, env); runErr == nil {
			t.Errorf("env %q: healthcheck succeeded (%s), want failure",
				env, strings.TrimSpace(out))
		}
	}
}
