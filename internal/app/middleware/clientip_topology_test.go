package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Infra audit M4: TRUST_CF_CONNECTING_IP=1 is for the
// Cloudflare Tunnel topology only — cloudflared on the same
// host, so the direct peer is loopback and the header is the
// value Cloudflare's edge set. A non-loopback peer (direct
// client, LAN proxy, or a Cloudflare edge address proxying
// straight to a public origin) must never get
// forwarded-header trust, gate on or not: the peer itself is
// the identity and Wrap's strip layer removes the headers.
func TestClientIPNonLoopbackPeerNeverTrusted(t *testing.T) {
	// The fallback gate must not leak into stamped requests,
	// and unstamped resolution below relies on it being off.
	SetTrustCFConnectingIP(false)
	defer SetTrustCFConnectingIP(false)

	cases := []struct {
		name string
		peer string
		want string
	}{
		{"public peer (direct client or CF edge)", "203.0.113.9:5555", "203.0.113.9"},
		{"private LAN peer (proxy/tunnel on another host)", "192.168.1.10:5555", "192.168.1.10"},
		{"ipv6 public peer", "[2001:db8::9]:5555", "2001:db8::9"},
		{"unparseable peer", "not-an-ip:5555", "not-an-ip"},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = c.peer
		req.Header.Set("CF-Connecting-IP", "198.51.100.7")
		req.Header.Set("X-Forwarded-For", "198.51.100.7")
		req.Header.Set("X-Forwarded-Proto", "https")

		// Stamped exactly as Wrap stamps a request on a
		// router with TRUST_CF_CONNECTING_IP=1.
		if got := ClientIP(stampRequest(req, true)); got != c.want {
			t.Errorf("%s: stamped ClientIP = %q, want peer %q", c.name, got, c.want)
		}
		// Unstamped but carrying the router's trust gate.
		if got := ClientIP(WithTrustCFConnectingIP(req, true)); got != c.want {
			t.Errorf("%s: trust-stamped ClientIP = %q, want peer %q", c.name, got, c.want)
		}

		// The strip layer removes every forwarded header
		// from a non-loopback peer even with trust on.
		var seen http.Header
		handler := (&M{trustCF: true}).stripUntrustedForwarded(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen = r.Header.Clone()
			}))
		handler.ServeHTTP(httptest.NewRecorder(), req)
		for _, name := range []string{"CF-Connecting-IP", "X-Forwarded-For", "X-Forwarded-Proto"} {
			if got := seen.Get(name); got != "" {
				t.Errorf("%s: %s = %q downstream, want stripped", c.name, name, got)
			}
		}
	}

	// Contrast: the supported topology — cloudflared on the
	// same host (loopback peer) with the gate on — honours
	// the edge-set CF-Connecting-IP.
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("CF-Connecting-IP", "198.51.100.7")
	req.Header.Set("X-Forwarded-For", "203.0.113.2")
	if got := ClientIP(stampRequest(req, true)); got != "198.51.100.7" {
		t.Errorf("loopback tunnel peer: ClientIP = %q, want CF 198.51.100.7", got)
	}
}
