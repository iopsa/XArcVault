//go:build !windows

package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// dockerHealthcheckForTest extracts the real HEALTHCHECK CMD-SHELL
// from the Dockerfile and prepares a stub wget that echoes its
// arguments, so the shipped shell itself is what is verified.
// It skips when sh is unavailable.
func dockerHealthcheckForTest(t *testing.T) (healthcheck, stubDir string) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh unavailable")
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	// Join the HEALTHCHECK continuation lines and take the
	// CMD-SHELL command.
	var cmdLines []string
	inHealthcheck := false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "HEALTHCHECK") {
			inHealthcheck = true
			continue
		}
		if !inHealthcheck {
			continue
		}
		cont := strings.HasSuffix(trimmed, `\`)
		cmdLines = append(cmdLines, strings.TrimSpace(strings.TrimSuffix(trimmed, `\`)))
		if !cont {
			break
		}
	}
	joined := strings.Join(cmdLines, " ")
	if !strings.HasPrefix(joined, "CMD-SHELL ") {
		t.Fatalf("could not extract HEALTHCHECK CMD-SHELL from Dockerfile: %q", joined)
	}
	healthcheck = strings.TrimPrefix(joined, "CMD-SHELL ")

	stubDir = t.TempDir()
	stub := "#!/bin/sh\necho \"wget $*\"\n"
	if err := os.WriteFile(filepath.Join(stubDir, "wget"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	return healthcheck, stubDir
}

// runHealthcheck runs the extracted healthcheck with exactly the
// given PORT/BIND_ADDR environment (plus PATH for the stub wget).
func runHealthcheck(t *testing.T, healthcheck, stubDir string, env map[string]string) (string, error) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh unavailable")
	}
	cmd := exec.Command(sh, "-c", healthcheck)
	cmd.Env = []string{"PATH=" + stubDir + string(os.PathListSeparator) + os.Getenv("PATH")}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, runErr := cmd.Output()
	return string(out), runErr
}

// Round 7 #2: the Docker HEALTHCHECK respects BIND_ADDR like the app
// (config.canonicalBindAddr): empty/whitespace-only is the 127.0.0.1
// default, brackets unwrap, wildcards probe loopback (0.0.0.0 ->
// 127.0.0.1, :: -> [::1]), a specific IPv4/IPv6/hostname is probed as
// bound (IPv6 bracketed, zone %-encoded), and values the app would
// reject fail the check instead of probing a nonsense URL.
func TestDockerHealthcheckBindAddr(t *testing.T) {
	healthcheck, stubDir := dockerHealthcheckForTest(t)
	for _, tc := range []struct {
		bind    string
		set     bool
		wantURL string // empty means the check must fail
	}{
		{set: false, wantURL: "http://127.0.0.1:3098/api/health"},
		{bind: "", set: true, wantURL: "http://127.0.0.1:3098/api/health"},
		{bind: "   ", set: true, wantURL: "http://127.0.0.1:3098/api/health"},
		{bind: "127.0.0.1", set: true, wantURL: "http://127.0.0.1:3098/api/health"},
		{bind: "0.0.0.0", set: true, wantURL: "http://127.0.0.1:3098/api/health"},
		{bind: " 0.0.0.0 ", set: true, wantURL: "http://127.0.0.1:3098/api/health"},
		{bind: "::", set: true, wantURL: "http://[::1]:3098/api/health"},
		{bind: "[::]", set: true, wantURL: "http://[::1]:3098/api/health"},
		{bind: "::0", set: true, wantURL: "http://[::1]:3098/api/health"},
		{bind: "0:0:0:0:0:0:0:0", set: true, wantURL: "http://[::1]:3098/api/health"},
		{bind: "::1", set: true, wantURL: "http://[::1]:3098/api/health"},
		{bind: "[::1]", set: true, wantURL: "http://[::1]:3098/api/health"},
		{bind: " [::1] ", set: true, wantURL: "http://[::1]:3098/api/health"},
		{bind: "192.168.1.5", set: true, wantURL: "http://192.168.1.5:3098/api/health"},
		{bind: "2001:db8::1", set: true, wantURL: "http://[2001:db8::1]:3098/api/health"},
		{bind: "fe80::1%eth0", set: true, wantURL: "http://[fe80::1%25eth0]:3098/api/health"},
		{bind: "[fe80::1%25eth0]", set: true, wantURL: "http://[fe80::1%25eth0]:3098/api/health"},
		{bind: "localhost", set: true, wantURL: "http://localhost:3098/api/health"},
		{bind: "my-host.example.com.", set: true, wantURL: "http://my-host.example.com.:3098/api/health"},
		{bind: "http://127.0.0.1", set: true},
		{bind: "127.0.0.1:3098", set: true},
		{bind: "localhost:3098", set: true},
		{bind: "a b", set: true},
		{bind: "[]", set: true},
		{bind: "host%zone", set: true},
		{bind: "127.0.0.1/x", set: true},
		{bind: "user@host", set: true},
	} {
		env := map[string]string{}
		if tc.set {
			env["BIND_ADDR"] = tc.bind
		}
		out, runErr := runHealthcheck(t, healthcheck, stubDir, env)
		if tc.wantURL == "" {
			if runErr == nil {
				t.Errorf("BIND_ADDR=%q: healthcheck succeeded (%s), want failure",
					tc.bind, strings.TrimSpace(out))
			}
			continue
		}
		if runErr != nil {
			t.Errorf("BIND_ADDR=%q: healthcheck failed: %v", tc.bind, runErr)
			continue
		}
		if !strings.Contains(out, tc.wantURL) {
			t.Errorf("BIND_ADDR=%q: healthcheck probed %q, want %s",
				tc.bind, strings.TrimSpace(out), tc.wantURL)
		}
	}
}

// Round 7 #3: PORT (and BIND_ADDR) padded with Unicode whitespace —
// NBSP, U+2003, U+0085, U+2028 and the rest of Go's TrimSpace set —
// is trimmed by the healthcheck shell exactly like the app trims it,
// while Unicode whitespace inside the value still fails the check.
func TestDockerHealthcheckUnicodeWhitespace(t *testing.T) {
	healthcheck, stubDir := dockerHealthcheckForTest(t)
	// Every rune unicode.IsSpace reports beyond ASCII.
	unicodeSpaces := []rune{
		'\u0085', '\u00a0', '\u1680',
		'\u2000', '\u2001', '\u2002', '\u2003', '\u2004', '\u2005',
		'\u2006', '\u2007', '\u2008', '\u2009', '\u200a',
		'\u2028', '\u2029', '\u202f', '\u205f', '\u3000',
	}
	for _, sp := range unicodeSpaces {
		for _, tc := range []struct {
			env     map[string]string
			wantURL string
		}{
			{map[string]string{"PORT": string(sp) + "3098" + string(sp)},
				"http://127.0.0.1:3098/api/health"},
			{map[string]string{"PORT": string(sp)},
				"http://127.0.0.1:3098/api/health"},
			{map[string]string{"BIND_ADDR": string(sp) + "::1" + string(sp)},
				"http://[::1]:3098/api/health"},
		} {
			out, runErr := runHealthcheck(t, healthcheck, stubDir, tc.env)
			if runErr != nil || !strings.Contains(out, tc.wantURL) {
				t.Errorf("env %q: probed %q (err %v), want %s",
					tc.env, strings.TrimSpace(out), runErr, tc.wantURL)
			}
		}
	}
	// Mixed ASCII + Unicode padding, and interior Unicode whitespace.
	out, runErr := runHealthcheck(t, healthcheck, stubDir,
		map[string]string{"PORT": "\u00a0 \u2003+03098\t\u2028\u0085"})
	if runErr != nil || !strings.Contains(out, "http://127.0.0.1:3098/api/health") {
		t.Errorf("mixed-padding PORT: probed %q (err %v), want 3098 loopback",
			strings.TrimSpace(out), runErr)
	}
	for _, port := range []string{"30\u00a098", "3098\u2003x", "\u200b3098"} {
		// Interior space / trailing junk / zero-width space (not a
		// Go space) must fail, exactly as canonicalPort rejects them.
		if out, runErr := runHealthcheck(t, healthcheck, stubDir,
			map[string]string{"PORT": port}); runErr == nil {
			t.Errorf("PORT=%q: healthcheck succeeded (%s), want failure",
				port, strings.TrimSpace(out))
		}
	}
}
