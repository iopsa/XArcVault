//go:build !windows

package app

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Round 6 #3: the Docker HEALTHCHECK canonicalizes PORT like the
// app (config.canonicalPort): trimmed, empty/whitespace-only means
// 3098, leading zeros and a leading "+" accepted, invalid or out-of-range fails
// the check. The test extracts the real CMD-SHELL from the
// Dockerfile and runs it under sh with a stub wget that echoes its
// arguments, so the shipped shell itself is what is verified.
func TestDockerHealthcheckPortCanonicalization(t *testing.T) {
	healthcheck, stubDir := dockerHealthcheckForTest(t)

	for _, tc := range []struct {
		port    string
		set     bool
		wantURL string // empty means the check must fail
	}{
		{set: false, wantURL: "http://127.0.0.1:3098/api/health"},
		{port: "", set: true, wantURL: "http://127.0.0.1:3098/api/health"},
		{port: "   ", set: true, wantURL: "http://127.0.0.1:3098/api/health"},
		{port: "\t \n", set: true, wantURL: "http://127.0.0.1:3098/api/health"},
		{port: "3098", set: true, wantURL: "http://127.0.0.1:3098/api/health"},
		{port: " 03098 ", set: true, wantURL: "http://127.0.0.1:3098/api/health"},
		{port: "+3098", set: true, wantURL: "http://127.0.0.1:3098/api/health"},
		{port: " 8080\t", set: true, wantURL: "http://127.0.0.1:8080/api/health"},
		{port: "65535", set: true, wantURL: "http://127.0.0.1:65535/api/health"},
		{port: "0", set: true},
		{port: "0000", set: true},
		{port: "65536", set: true},
		{port: "99999999999999999999", set: true},
		{port: "abc", set: true},
		{port: "30 98", set: true},
		{port: "3098/x", set: true},
		{port: "-1", set: true},
		{port: "+", set: true},
		{port: "++3098", set: true},
	} {
		cmd := exec.Command("sh", "-c", healthcheck)
		env := []string{"PATH=" + stubDir + string(os.PathListSeparator) + os.Getenv("PATH")}
		if tc.set {
			env = append(env, "PORT="+tc.port)
		}
		cmd.Env = env
		out, runErr := cmd.Output()
		if tc.wantURL == "" {
			if runErr == nil {
				t.Errorf("PORT=%q: healthcheck succeeded (%s), want failure", tc.port, out)
			}
			continue
		}
		if runErr != nil {
			t.Errorf("PORT=%q: healthcheck failed: %v", tc.port, runErr)
			continue
		}
		if !strings.Contains(string(out), tc.wantURL) {
			t.Errorf("PORT=%q: healthcheck probed %q, want %s", tc.port, strings.TrimSpace(string(out)), tc.wantURL)
		}
	}
}
