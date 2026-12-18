package middleware

import (
	"net"
	"net/http"
	"strings"
)

// ClientIP is the single client-IP resolver for the whole panel: rate
// limiting, audit logging and login bookkeeping must all call this so
// their identities never diverge.
//
// Trust model: forwarded headers are honoured ONLY when the direct TCP
// peer is loopback (the trusted reverse proxy / Cloudflare Tunnel on
// the same host). Wrap also strips them from non-loopback peers, but
// this resolver re-checks the peer itself so callers outside Wrap are
// equally safe. From a loopback peer, in order:
//
//  1. CF-Connecting-IP (set by Cloudflare, single value): used when it
//     parses as a non-loopback, non-unspecified IP.
//  2. Exactly the RIGHTMOST X-Forwarded-For entry — the one appended
//     by the trusted loopback hop. Earlier entries are whatever the
//     client sent the proxy and are never scanned: if the rightmost
//     entry is loopback, unspecified or unparseable, the peer itself
//     is the identity (no leftward fallback a client could spoof by
//     prepending a victim's address).
//
// Multi-line headers are joined in wire order before parsing, so a
// proxy that emits X-Forwarded-For as several header lines resolves
// the same as one comma-joined line. The result is the canonical
// net.IP spelling (IPv4-mapped IPv6 collapses to IPv4).
func ClientIP(r *http.Request) string {
	peer, peerStr := peerIP(r)
	if peer == nil || !peer.IsLoopback() {
		return peerStr
	}
	if ip := parseForwardedIP(joinedHeader(r, "CF-Connecting-IP")); ip != nil {
		return ip.String()
	}
	xff := joinedHeader(r, "X-Forwarded-For")
	if xff != "" {
		rightmost := xff
		if i := strings.LastIndex(xff, ","); i != -1 {
			rightmost = xff[i+1:]
		}
		if ip := parseForwardedIP(rightmost); ip != nil {
			return ip.String()
		}
	}
	return peerStr
}

// parseForwardedIP parses one forwarded-header value, rejecting
// loopback, unspecified and multicast addresses: a proxy asserting
// any of those is misconfigured or spoofed (a multicast address is
// never a client), and none may become a bucket/audit identity
// distinct from the peer.
func parseForwardedIP(v string) net.IP {
	ip := net.ParseIP(strings.TrimSpace(v))
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return nil
	}
	return ip
}

// joinedHeader returns every header line for name joined with ", " in
// wire order (Header.Get would silently drop all but the first line).
func joinedHeader(r *http.Request, name string) string {
	return strings.Join(r.Header.Values(name), ", ")
}

// peerIP returns the direct TCP peer IP and its canonical string form.
// When RemoteAddr does not parse, the raw host part is returned as the
// string so callers still get a stable (if untrusted-shape) identity.
func peerIP(r *http.Request) (net.IP, string) {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return ip, ip.String()
	}
	return nil, host
}

// peerIsLoopback reports whether the direct TCP peer is a loopback
// address (the trusted reverse-proxy position).
func peerIsLoopback(r *http.Request) bool {
	ip, _ := peerIP(r)
	return ip != nil && ip.IsLoopback()
}

// clientBucketKey normalises a ClientIP identity for rate-limit
// bucketing: IPv6 clients are bucketed by their /64 prefix, so
// rotating through addresses inside one delegated prefix (the usual
// end-site allocation) cannot mint fresh buckets. IPv4 and
// unparseable identities bucket as themselves.
func clientBucketKey(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() != nil {
		return ip
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}
