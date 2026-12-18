package middleware

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
)

// trustCFConnectingIP gates honouring CF-Connecting-IP. It is
// OFF by default and enabled only via TRUST_CF_CONNECTING_IP=1
// (config.TrustCFConnectingIP, wired in New): the header is only
// trustworthy when Cloudflare itself overwrites it (Cloudflare
// Tunnel / CF-fronted proxy). A generic loopback reverse proxy
// (nginx/Caddy) forwards a client-supplied CF-Connecting-IP
// verbatim unless explicitly configured to strip it, so trusting
// it by default would let any client rotate the header to mint
// fresh rate-limit buckets and forge audit identities. The gate
// is per-router: Wrap stamps it on each request context, since
// ClientIP's callers (handlers, limiters) do not all carry the
// config. The atomic below is only the fallback for requests
// that never passed through Wrap.
var trustCFConnectingIP atomic.Bool

// SetTrustCFConnectingIP sets the fallback CF-Connecting-IP trust
// gate for requests that did not pass through a router's Wrap
// (direct handler tests). Production requests carry their own
// router's gate in the request context (see WithTrustCFConnectingIP),
// so constructing a second router never flips the first router's
// trust decision. Tests that set it must restore it.
func SetTrustCFConnectingIP(trust bool) { trustCFConnectingIP.Store(trust) }

// TrustCFConnectingIP reports the fallback gate state.
func TrustCFConnectingIP() bool { return trustCFConnectingIP.Load() }

type trustCFConnectingIPKey struct{}

// WithTrustCFConnectingIP stamps one router's CF trust decision on
// the request. ClientIP prefers it over the process fallback.
func WithTrustCFConnectingIP(r *http.Request, trust bool) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), trustCFConnectingIPKey{}, trust))
}

func trustCFConnectingIPFor(r *http.Request) bool {
	if v, ok := r.Context().Value(trustCFConnectingIPKey{}).(bool); ok {
		return v
	}
	return trustCFConnectingIP.Load()
}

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
//  1. CF-Connecting-IP — ONLY when TRUST_CF_CONNECTING_IP=1
//     (SetTrustCFConnectingIP): set by Cloudflare, single value,
//     used when it parses as a non-loopback, non-unspecified IP.
//     Off by default: a non-Cloudflare loopback proxy forwards a
//     client-supplied value verbatim, which would be a spoofable
//     rate-limit/audit identity.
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
	if trustCFConnectingIPFor(r) {
		if ip := parseForwardedIP(joinedHeader(r, "CF-Connecting-IP")); ip != nil {
			return ip.String()
		}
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
