//go:build !windows

package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 8 #1+#2: the Docker HEALTHCHECK presents a loopback Host
// header and ignores proxy configuration. Probing a specific
// BIND_ADDR (192.168.x.x, a hostname, a specific IPv6) with that
// address as Host failed hostCheck (loopback or app domain only)
// with 403, so such containers were permanently unhealthy even
// though the app was serving; and an egress http_proxy in the
// container environment could route the local probe through a
// proxy. The extracted shell is run with a stub wget that echoes
// its arguments and the proxy variables it inherited.
func TestDockerHealthcheckLoopbackHostAndNoProxy(t *testing.T) {
	healthcheck, _ := dockerHealthcheckForTest(t)

	stubDir := t.TempDir()
	stub := "#!/bin/sh\n" +
		"echo \"wget $*\"\n" +
		"echo \"proxy=[${http_proxy-}][${https_proxy-}][${ftp_proxy-}][${all_proxy-}][${no_proxy-}]" +
		"[${HTTP_PROXY-}][${HTTPS_PROXY-}][${FTP_PROXY-}][${ALL_PROXY-}][${NO_PROXY-}]\"\n"
	if err := os.WriteFile(filepath.Join(stubDir, "wget"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}

	proxyEnv := map[string]string{
		"http_proxy":  "http://proxy.example.com:3128",
		"https_proxy": "http://proxy.example.com:3128",
		"ftp_proxy":   "http://proxy.example.com:3128",
		"all_proxy":   "http://proxy.example.com:3128",
		"no_proxy":    "example.com",
		"HTTP_PROXY":  "http://proxy.example.com:3128",
		"HTTPS_PROXY": "http://proxy.example.com:3128",
		"FTP_PROXY":   "http://proxy.example.com:3128",
		"ALL_PROXY":   "http://proxy.example.com:3128",
		"NO_PROXY":    "example.com",
	}

	for _, tc := range []struct {
		bind    string
		port    string
		wantURL string
		wantArg string // Host header argument, as the stub echoes it
	}{
		// Specific addresses are still probed as bound (TCP
		// target), but with a loopback Host header.
		{bind: "192.168.1.5", wantURL: "http://192.168.1.5:3098/api/health",
			wantArg: "--header=Host: 127.0.0.1:3098"},
		{bind: "my-host.example.com", wantURL: "http://my-host.example.com:3098/api/health",
			wantArg: "--header=Host: 127.0.0.1:3098"},
		{bind: "2001:db8::1", wantURL: "http://[2001:db8::1]:3098/api/health",
			wantArg: "--header=Host: 127.0.0.1:3098"},
		{bind: "fe80::1%eth0", wantURL: "http://[fe80::1%25eth0]:3098/api/health",
			wantArg: "--header=Host: 127.0.0.1:3098"},
		// Wildcard/loopback binds keep probing loopback, now with
		// the explicit loopback Host as well, and the Host port
		// follows $PORT.
		{bind: "0.0.0.0", port: "8080", wantURL: "http://127.0.0.1:8080/api/health",
			wantArg: "--header=Host: 127.0.0.1:8080"},
		{bind: "::", wantURL: "http://[::1]:3098/api/health",
			wantArg: "--header=Host: 127.0.0.1:3098"},
	} {
		env := map[string]string{"BIND_ADDR": tc.bind}
		for k, v := range proxyEnv {
			env[k] = v
		}
		if tc.port != "" {
			env["PORT"] = tc.port
		}
		out, runErr := runHealthcheck(t, healthcheck, stubDir, env)
		if runErr != nil {
			t.Errorf("BIND_ADDR=%q: healthcheck failed: %v (%s)",
				tc.bind, runErr, strings.TrimSpace(out))
			continue
		}
		if !strings.Contains(out, tc.wantURL) {
			t.Errorf("BIND_ADDR=%q: probed %q, want URL %s",
				tc.bind, strings.TrimSpace(out), tc.wantURL)
		}
		if !strings.Contains(out, tc.wantArg) {
			t.Errorf("BIND_ADDR=%q: wget args %q, want loopback Host %q",
				tc.bind, strings.TrimSpace(out), tc.wantArg)
		}
		if !strings.Contains(out, "-Y off") {
			t.Errorf("BIND_ADDR=%q: wget args %q, want proxying disabled (-Y off)",
				tc.bind, strings.TrimSpace(out))
		}
		if !strings.Contains(out, "proxy=[][][][][][][][][][]") {
			t.Errorf("BIND_ADDR=%q: proxy variables not unset for wget: %q",
				tc.bind, strings.TrimSpace(out))
		}
	}
}
