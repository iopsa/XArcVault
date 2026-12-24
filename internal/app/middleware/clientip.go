package middleware

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
)

// trustCFConnectingIP gates honouring CF-Connecting-IP. It is
// OFF by default and enabled only via TRUST_CF_CONNECTING_IP=1
// (config.TrustCFConnectingIP, wired in New). The one topology
// it is for: Cloudflare Tunnel with cloudflared on the SAME
// host as the panel, so the direct TCP peer is loopback and
// the CF-Connecting-IP value arriving over the tunnel is the
// one Cloudflare's edge set (overwriting any client-supplied
// value) before handing the request to cloudflared.
// Production runs exactly that (loopback peer + the env in a
// systemd drop-in).
//
// It is NOT for Cloudflare proxying directly to a public
// origin: there the direct peer is a Cloudflare edge address
// (non-loopback), and forwarded headers from a non-loopback
// peer are never honoured, TRUST_CF_CONNECTING_IP=1 or not —
// the peer itself is the identity. Enabling the gate only
// makes sense when the origin accepts connections solely
// from the local tunnel/proxy (bind loopback, or firewall
// the port to loopback): a publicly reachable origin can be
// hit directly, bypassing Cloudflare, and any local process
// able to connect from loopback can assert forwarded
// headers. A generic loopback reverse proxy (nginx/Caddy)
// likewise forwards a client-supplied CF-Connecting-IP
// verbatim unless explicitly configured to strip it, so
// trusting it by default would let any client rotate the
// header to mint fresh rate-limit buckets and forge audit
// identities. The gate is per-router: Wrap stamps it on
// each request context, since ClientIP's callers (handlers,
// limiters) do not all carry the config. The atomic below
// is only the fallback for requests that never passed
// through Wrap.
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

// requestStamp is the per-request identity state Wrap computes once
// at the router edge and every downstream layer reuses: the CF
// trust gate, the resolved client IP, the normalised Host and
// whether the direct peer is loopback. Before the stamp, each of
// those was re-derived per layer (rejection guard, flood limiter,
// route limiter, host check, secure-request check, audit) — several
// IP parses and Host normalisations per request. The values are
// fixed at the edge: the peer and Host cannot change downstream,
// and the client IP is resolved with the same trust rules the
// strip layer then enforces (forwarded headers from a non-loopback
// peer are ignored by the resolver itself, and CF-Connecting-IP is
// read only when this router trusts it), so resolving before the
// strip yields exactly the identity resolving after it would.
// Requests that never passed through Wrap carry no stamp (or a
// trust-only stamp from WithTrustCFConnectingIP) and resolve live,
// as before.
type requestStamp struct {
	trustCF     bool
	clientIP    string
	hasClientIP bool
	// bucketKey is clientBucketKey(clientIP), computed once
	// here: a request crosses up to three limiters
	// (rejection guard, flood, route), each reserving and
	// releasing, so deriving it per limiter call re-parsed
	// the IP ~6x per request (and re-formatted the IPv6
	// /64 key, allocating, every time).
	bucketKey    string
	hasBucketKey bool
	hostOnly     string
	hasHost      bool
	peerLoopback bool
	hasPeer      bool
}

type requestStampKey struct{}

// WithTrustCFConnectingIP stamps one router's CF trust decision on
// the request. ClientIP prefers it over the process fallback.
func WithTrustCFConnectingIP(r *http.Request, trust bool) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), requestStampKey{},
		requestStamp{trustCF: trust}))
}

// stampRequest computes the full requestStamp for Wrap.
func stampRequest(r *http.Request, trustCF bool) *http.Request {
	peer, peerStr, peerOK := peerAddr(r)
	stamp := requestStamp{
		trustCF:      trustCF,
		hostOnly:     HostOnly(r.Host),
		hasHost:      true,
		peerLoopback: peerOK && peer.IsLoopback(),
		hasPeer:      true,
		hasClientIP:  true,
	}
	stamp.clientIP = resolveClientIP(r, trustCF, peer, peerStr, peerOK)
	stamp.bucketKey = clientBucketKey(stamp.clientIP)
	stamp.hasBucketKey = true
	return r.WithContext(context.WithValue(r.Context(), requestStampKey{}, stamp))
}

func stampFor(r *http.Request) (requestStamp, bool) {
	stamp, ok := r.Context().Value(requestStampKey{}).(requestStamp)
	return stamp, ok
}

func trustCFConnectingIPFor(r *http.Request) bool {
	if stamp, ok := stampFor(r); ok {
		return stamp.trustCF
	}
	return trustCFConnectingIP.Load()
}

// hostOnlyFor is HostOnly(r.Host), reusing Wrap's stamp when present.
func hostOnlyFor(r *http.Request) string {
	if stamp, ok := stampFor(r); ok && stamp.hasHost {
		return stamp.hostOnly
	}
	return HostOnly(r.Host)
}

// ClientIP is the single client-IP resolver for the whole panel: rate
// limiting, audit logging and login bookkeeping must all call this so
// their identities never diverge.
//
// Trust model: forwarded headers are honoured ONLY when the direct TCP
// peer is loopback (a trusted same-host reverse proxy or
// cloudflared; production is reached through a Cloudflare
// Tunnel whose cloudflared connects from loopback). A
// non-loopback peer — a direct client, a LAN proxy, or a
// Cloudflare edge address proxying straight to a public
// origin — gets no forwarded-header trust at all: the peer
// address itself is the identity, whatever CF-Connecting-IP
// or X-Forwarded-For it sends, and even with
// TRUST_CF_CONNECTING_IP=1. Wrap also strips those headers
// from non-loopback peers, but this resolver re-checks the
// peer itself so callers outside Wrap are equally safe.
// From a loopback peer, in order:
//
//  1. CF-Connecting-IP — ONLY when TRUST_CF_CONNECTING_IP=1
//     (SetTrustCFConnectingIP): the value Cloudflare's edge
//     set before the tunnel, single value, used when it
//     parses as a non-loopback, non-unspecified IP. Off by
//     default: a non-Cloudflare loopback proxy forwards a
//     client-supplied value verbatim, which would be a
//     spoofable rate-limit/audit identity.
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
// IP spelling (IPv4-mapped IPv6 collapses to IPv4).
func ClientIP(r *http.Request) string {
	if stamp, ok := stampFor(r); ok && stamp.hasClientIP {
		return stamp.clientIP
	}
	peer, peerStr, peerOK := peerAddr(r)
	return resolveClientIP(r, trustCFConnectingIPFor(r), peer, peerStr, peerOK)
}

func resolveClientIP(r *http.Request, trustCF bool, peer netip.Addr, peerStr string, peerOK bool) string {
	if !peerOK || !peer.IsLoopback() {
		return peerStr
	}
	if trustCF {
		if ip, ok := parseForwardedIP(joinedHeader(r, "CF-Connecting-IP")); ok {
			return ip.String()
		}
	}
	xff := joinedHeader(r, "X-Forwarded-For")
	if xff != "" {
		rightmost := xff
		if i := strings.LastIndex(xff, ","); i != -1 {
			rightmost = xff[i+1:]
		}
		if ip, ok := parseForwardedIP(rightmost); ok {
			return ip.String()
		}
	}
	return peerStr
}

// parseForwardedIP parses one forwarded-header value, rejecting
// loopback, unspecified and multicast addresses: a proxy asserting
// any of those is misconfigured or spoofed (a multicast address is
// never a client), and none may become a bucket/audit identity
// distinct from the peer. Zoned addresses are rejected too
// (net.ParseIP, the previous parser, never accepted a zone).
func parseForwardedIP(v string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(v))
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return netip.Addr{}, false
	}
	return ip, true
}

// joinedHeader returns every header line for name joined with ", " in
// wire order (Header.Get would silently drop all but the first line).
// The single-line case (nearly every request) returns the line
// itself without allocating a joined copy.
func joinedHeader(r *http.Request, name string) string {
	values := r.Header.Values(name)
	switch len(values) {
	case 0:
		return ""
	case 1:
		return values[0]
	}
	return strings.Join(values, ", ")
}

// peerAddr returns the direct TCP peer address and its canonical
// string form. When RemoteAddr does not parse, the raw host part is
// returned as the string so callers still get a stable (if
// untrusted-shape) identity. netip parsing allocates nothing; the
// canonical string reuses the RemoteAddr host substring when it is
// already canonical (the net/http server always produces that
// shape), avoiding a formatting allocation per request.
func peerAddr(r *http.Request) (netip.Addr, string, bool) {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	trimmed := strings.Trim(host, "[]")
	ip, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, host, false
	}
	ip = ip.Unmap()
	if ip.Is4() && !strings.Contains(trimmed, ":") {
		// IPv4 RemoteAddr from the server is already the
		// canonical dotted quad netip would format (ParseAddr
		// rejected leading zeros and other non-canonical
		// spellings), so reuse the substring. A colon means
		// the wire form was IPv4-mapped IPv6, whose canonical
		// string is the dotted quad, not the substring.
		return ip, trimmed, true
	}
	return ip, ip.String(), true
}

// peerIsLoopback reports whether the direct TCP peer is a loopback
// address (the trusted reverse-proxy position).
func peerIsLoopback(r *http.Request) bool {
	if stamp, ok := stampFor(r); ok && stamp.hasPeer {
		return stamp.peerLoopback
	}
	ip, _, ok := peerAddr(r)
	return ok && ip.IsLoopback()
}

// bucketKeyFor is clientBucketKey(ClientIP(r)), reusing Wrap's
// stamp when present so the limiters a request crosses share one
// derivation. Unstamped requests (a Limiter used without Wrap)
// derive it once per limiter wrap, still shared by that wrap's
// reserve and release.
func bucketKeyFor(r *http.Request) string {
	if stamp, ok := stampFor(r); ok && stamp.hasBucketKey {
		return stamp.bucketKey
	}
	return clientBucketKey(ClientIP(r))
}

// clientBucketKey normalises a ClientIP identity for rate-limit
// bucketing: IPv6 clients are bucketed by their /64 prefix, so
// rotating through addresses inside one delegated prefix (the usual
// end-site allocation) cannot mint fresh buckets. IPv4 and
// unparseable identities bucket as themselves.
func clientBucketKey(ip string) string {
	if strings.IndexByte(ip, ':') == -1 {
		// No colon: an IPv4 identity or an unparseable one,
		// both bucketed as themselves — skip the parse the
		// common case used to pay per limiter call.
		return ip
	}
	if strings.Contains(ip, "%") {
		return ip // zoned: never a ClientIP result; bucket as itself
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Unmap().Is4() {
		return ip
	}
	raw := addr.As16()
	for i := 8; i < 16; i++ {
		raw[i] = 0
	}
	return netip.AddrFrom16(raw).String() + "/64"
}
