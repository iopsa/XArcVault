//go:build !windows

package app

import (
	"strings"
	"testing"
)

// Round 29 (Low) #1: the Docker HEALTHCHECK only mapped a few
// exact wildcard spellings (::, ::0, 0::, the full zero form)
// to loopback, while the app canonicalizes every all-zero
// spelling net.ParseIP accepts — 0::0, 0000::, ::0000, padded
// full forms, a dotted 0.0.0.0 tail, and the IPv4-mapped zero
// forms ::ffff:0.0.0.0 / 0:0:0:0:0:ffff:0:0 (canonical
// 0.0.0.0) — so those BIND_ADDR values served fine but probed
// the literal unspecified address and stayed permanently
// unhealthy. The shell now parses the groups: all-zero IPv6
// spellings probe [::1], mapped-zero spellings probe
// 127.0.0.1, and real addresses that merely contain zeros or
// an ffff group elsewhere probe as bound. The app side of
// this matrix is pinned in config's audit_round29_test.go.
func TestDockerHealthcheckWildcardSpellings(t *testing.T) {
	healthcheck, stubDir := dockerHealthcheckForTest(t)
	for _, tc := range []struct {
		bind    string
		wantURL string
	}{
		// IPv4 wildcard and IPv4-mapped zero (canonical
		// 0.0.0.0) probe IPv4 loopback.
		{"0.0.0.0", "http://127.0.0.1:3098/api/health"},
		{"::ffff:0.0.0.0", "http://127.0.0.1:3098/api/health"},
		{"::FFFF:0.0.0.0", "http://127.0.0.1:3098/api/health"},
		{"[::ffff:0.0.0.0]", "http://127.0.0.1:3098/api/health"},
		{"0:0:0:0:0:ffff:0:0", "http://127.0.0.1:3098/api/health"},
		{"0:0:0:0:0:ffff:0.0.0.0", "http://127.0.0.1:3098/api/health"},
		{"::ffff:0:0", "http://127.0.0.1:3098/api/health"},
		{"0::ffff:0:0", "http://127.0.0.1:3098/api/health"},
		{"0:0:0:0:0:ffff::", "http://127.0.0.1:3098/api/health"},
		// All-zero IPv6 spellings (canonical ::) probe IPv6
		// loopback.
		{"::", "http://[::1]:3098/api/health"},
		{"::0", "http://[::1]:3098/api/health"},
		{"0::", "http://[::1]:3098/api/health"},
		{"0::0", "http://[::1]:3098/api/health"},
		{"0000::", "http://[::1]:3098/api/health"},
		{"::0000", "http://[::1]:3098/api/health"},
		{"[0::0]", "http://[::1]:3098/api/health"},
		{"0:0:0:0:0:0:0:0", "http://[::1]:3098/api/health"},
		{"0000:0000:0000:0000:0000:0000:0000:0000", "http://[::1]:3098/api/health"},
		{"::0.0.0.0", "http://[::1]:3098/api/health"},
		{"0::0.0.0.0", "http://[::1]:3098/api/health"},
		{"0:0:0:0:0:0:0.0.0.0", "http://[::1]:3098/api/health"},
		// Non-wildcards probe as bound, including addresses
		// with zero groups or an ffff group outside the
		// mapped position, and spellings the app rejects
		// (which must not be mistaken for wildcards).
		{"127.0.0.1", "http://127.0.0.1:3098/api/health"},
		{"::1", "http://[::1]:3098/api/health"},
		{"0.0.0.1", "http://0.0.0.1:3098/api/health"},
		{"::ffff:127.0.0.1", "http://[::ffff:127.0.0.1]:3098/api/health"},
		{"192.168.1.5", "http://192.168.1.5:3098/api/health"},
		{"fe80::1", "http://[fe80::1]:3098/api/health"},
		{"fe80::", "http://[fe80::]:3098/api/health"},
		{"1::", "http://[1::]:3098/api/health"},
		{"ffff::", "http://[ffff::]:3098/api/health"},
		{"::ffff", "http://[::ffff]:3098/api/health"},
		{"::ffff:0", "http://[::ffff:0]:3098/api/health"},
		{"0:0:0:0:ffff:0:0", "http://[0:0:0:0:ffff:0:0]:3098/api/health"},
		{"00000::", "http://[00000::]:3098/api/health"},
		{"0:0:0:0:0:0:0:0:0", "http://[0:0:0:0:0:0:0:0:0]:3098/api/health"},
		{"00.0.0.0", "http://00.0.0.0:3098/api/health"},
	} {
		out, runErr := runHealthcheck(t, healthcheck, stubDir,
			map[string]string{"BIND_ADDR": tc.bind})
		if runErr != nil || !strings.Contains(out, tc.wantURL) {
			t.Errorf("BIND_ADDR=%q: probed %q (err %v), want %s",
				tc.bind, strings.TrimSpace(out), runErr, tc.wantURL)
		}
	}
}
