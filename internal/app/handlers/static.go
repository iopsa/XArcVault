package handlers

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"

	"drivestash/internal/app/config"
	"drivestash/internal/app/drive"
	"drivestash/internal/app/middleware"
)

// ConfigJS serves GET /config.js: runtime config for the admin frontend,
// generated from env/oauth_config.json, no-store cached. It deliberately
// does NOT include the admin username: this file is unauthenticated, and
// disclosing the (possibly renamed) username would hand credential
// guessers half of the login. The login form defaults to "admin" and the
// operator types a renamed username themselves.
func ConfigJS(cfg *config.Config) http.Handler {
	type cfgJS struct {
		BackendURL  string `json:"backendUrl"`
		AuthURL     string `json:"authUrl"`
		OAuthOrigin string `json:"oauthOrigin"`
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload := cfgJS{
			BackendURL:  trustedOriginURL(cfg.BackendURL()),
			AuthURL:     trustedOriginURL(cfg.AuthURL()),
			OAuthOrigin: trustedOAuthOrigin(cfg.RedirectURI()),
		}
		data, _ := json.Marshal(payload)
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(jsonWriteTimeout))
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("window.ARCHIVE_CONFIG = " + string(data) + ";\n"))
	})
}

// trustedOriginURL blanks a placeholder BACKEND_URL/AUTH_URL
// naming a reserved example domain (copied verbatim from
// documentation): the frontend must fall back to its own origin
// instead of calling example.com, matching the middleware's
// refusal to trust such an origin for CORS/CSP.
// trustedOAuthOrigin is trustedOriginURL for the redirect URI's
// origin: a reserved-example placeholder redirect must not join
// the frontend postMessage allowlist.
func trustedOAuthOrigin(raw string) string {
	origin := oauthURLHost(raw)
	if origin == "" {
		return ""
	}
	u, err := url.Parse(origin)
	if err != nil || config.IsReservedExampleHost(u.Hostname()) {
		return ""
	}
	return origin
}

func trustedOriginURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || config.IsReservedExampleHost(u.Hostname()) {
		return ""
	}
	return raw
}

// panelGate returns 403 only when the panel is restricted to domain hosts
// (admin_domain_only) and the request comes from a local host. The
// local-host definition is middleware.IsLocalHost — the same one
// the login gate and the API auth gates use (localhost, any
// loopback IP literal such as 127.0.0.2, *.localhost) — so the
// shell is not served on a spelling login would refuse (round 13
// low; this gate previously used the narrower IsLoopbackHost).
// The hostCheck middleware already limits every request to the app
// domain or loopback, so any other host is allowed here.
func panelGate(cfg *config.Config, w http.ResponseWriter, r *http.Request) bool {
	if cfg.AdminDomainOnly() && middleware.IsLocalHost(hostHeader(r)) {
		writeErr(w, http.StatusForbidden, "Access denied.")
		return false
	}
	return true
}

// gzipCache holds precompressed static assets keyed by
// path+size+mtime: app.js is ~229KB raw, ~62KB gzipped, and the
// origin served it uncompressed (Cloudflare may compress at the
// edge, direct/LAN access paid full size on every cold load).
//
// Bounded (entries + total bytes, FIFO eviction): keys embed
// mtime, so every deploy that touches an asset would otherwise
// pin the previous generation's bytes forever. Compression is
// singleflight per key: the static routes are unauthenticated
// and flood-exempt, so a cold-cache burst must not fan out into
// N parallel BestCompression runs of app.js.
const (
	gzipCacheMaxEntries = 24
	// Round 35 low: 2MiB total meant a single compressed
	// asset over 2MiB was served but never retained, so
	// every request re-paid BestCompression. 16MiB total
	// retains any asset under the raw cap worth serving
	// compressed, still bounded well inside the service
	// memory cap.
	gzipCacheMaxBytes = 16 << 20
	// gzipMaxRawBytes caps the asset size worth reading into
	// memory to compress: panel assets are ~229KB; anything
	// far larger serves plain via ServeContent streaming.
	gzipMaxRawBytes = 8 << 20
	// gzipNegativeTTL is the short negative-cache lifetime for
	// incompressible/unreadable/mismatched assets, so every
	// request does not re-read + re-compress them (round 9
	// M10). Short because a deploy changes size/mtime (a new
	// key) anyway; this only covers same-key repeats.
	gzipNegativeTTL = 10 * time.Second
	// gzipNegativeLongTTL is for PROVEN incompressible
	// assets (compressed >= raw, round 35 low): the key
	// embeds size+mtime, so a deploy is a new key and a
	// long negative entry cannot serve stale decisions.
	// The old 10s TTL re-ran quality-11 brotli on
	// incompressible assets (woff2 fonts) every 10s.
	gzipNegativeLongTTL = 24 * time.Hour
	gzipNegativeMax     = 64
)

// compressSem bounds concurrent static compressions
// globally (round 35 low): singleflight is per asset, so
// a cold burst across many assets could still fan out
// into parallel quality-11 brotli runs on unauthenticated
// routes. Two at a time; waiters serve plain on ctx
// cancel instead of queueing unboundedly.
var compressSem = make(chan struct{}, 2)

// compressWaitTimeout bounds how long one request waits
// for a compression leader / semaphore slot (round 38
// low): the aborted-leader retry loop previously had no
// bound besides the request ctx, so leader churn (a
// stream of disconnecting clients repeatedly aborting
// the leader) could pin a waiter indefinitely. On
// expiry the caller serves plain (or 406 when identity
// was refused), exactly as for an incompressible asset.
// Var so tests can shrink it.
var compressWaitTimeout = 20 * time.Second

type gzipCall struct {
	done chan struct{}
	data []byte
	ok   bool
	// aborted: the leader's ctx died while queued on
	// compressSem (round 36 low). Waiters with a live
	// ctx retry instead of inheriting the abort as a
	// plain/406 verdict.
	aborted bool
}

// gzipCacheKey identifies one asset version. A struct key
// (performance pass): the old fmt.Sprintf("%s|%d|%d", ...) key
// allocated on every static request, cache hit included.
type gzipCacheKey struct {
	path     string
	size     int64
	mtime    int64  // UnixNano
	encoding string // "br" or "gzip" (round 34)
}

func gzipCacheKeyFor(path string, info os.FileInfo) gzipCacheKey {
	return compressedCacheKeyFor(path, info, "gzip")
}

func compressedCacheKeyFor(path string, info os.FileInfo, encoding string) gzipCacheKey {
	return gzipCacheKey{path: path, size: info.Size(), mtime: info.ModTime().UnixNano(), encoding: encoding}
}

type gzipCacheT struct {
	mu       sync.Mutex
	entries  map[gzipCacheKey][]byte
	order    []gzipCacheKey // FIFO insertion order of entries keys
	bytes    int
	inflight map[gzipCacheKey]*gzipCall
	// negative caches failed compressions by key until the
	// expiry time (see gzipNegativeTTL). Lazily initialized:
	// tests construct gzipCacheT without it.
	negative map[gzipCacheKey]time.Time
	// warming marks keys with a background compression
	// already kicked (kickBackgroundCompression), so a cold
	// burst spawns one goroutine per asset version, not one
	// per request. Lazily initialized like negative.
	warming map[gzipCacheKey]bool
}

var gzipCache = &gzipCacheT{
	entries:  make(map[gzipCacheKey][]byte),
	inflight: make(map[gzipCacheKey]*gzipCall),
}

// compressibleStaticExt reports whether path's type is worth
// gzip-encoding at the origin.
func compressibleStaticExt(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".js", ".css", ".html", ".svg":
		// woff2 (and other font formats) are already
		// compressed internally (round 35 low): skip the
		// outer pass entirely instead of re-running
		// quality-11 brotli to rediscover that every
		// negative-cache expiry.
		return true
	}
	return false
}

func gzippedStatic(path string, info os.FileInfo) ([]byte, bool) {
	return gzippedStaticCtx(context.Background(), path, info)
}

// gzippedStaticCtx is gzippedStatic with a cancellable
// singleflight wait (round 9 M10): a waiter whose client left
// stops waiting instead of pinning the handler until the
// leader's compression finishes. The leader itself is bounded
// (validated, size-capped read) and completes for other waiters.
func gzippedStaticCtx(ctx context.Context, path string, info os.FileInfo) ([]byte, bool) {
	return compressedStaticCtx(ctx, path, info, "gzip")
}

// compressedStaticCtx is gzippedStaticCtx for one content
// encoding ("br" or "gzip", round 34): same bounded
// singleflight cache, keyed per encoding.
func compressedStaticCtx(ctx context.Context, path string, info os.FileInfo, encoding string) ([]byte, bool) {
	return compressedStaticCtxDeadline(ctx, path, info, encoding,
		time.Now().Add(compressWaitTimeout))
}

// compressedStaticCtxDeadline is compressedStaticCtx with
// a caller-owned wait deadline (round 39 low): one
// request trying br then gzip previously got a fresh
// compressWaitTimeout per encoding, so the per-request
// waiter bound was really 2x the documented bound.
// serveStaticFile creates ONE deadline for the request
// and shares it across encodings; cache hits still serve
// after it (they do not wait).
func compressedStaticCtxDeadline(ctx context.Context, path string, info os.FileInfo, encoding string, waitDeadline time.Time) ([]byte, bool) {
	if !compressibleStaticExt(path) {
		return nil, false
	}
	// Deterministic quality (round 36 low): warming and
	// on-demand compression use the SAME max quality.
	// The round-35 split (brotli 11 warmed, 9 on demand)
	// raced two different byte streams under one strong
	// ETag -- a client revalidating q9 bytes could 304
	// against q11 bytes after a cache eviction, which a
	// strong ETag must never allow. Warming normally
	// fills the cache; a cold brotli request with a gzip
	// or identity alternative defers this cost to the
	// background instead of blocking on it
	// (serveStaticFile).
	key := compressedCacheKeyFor(path, info, encoding)
	for {
		gzipCache.mu.Lock()
		if hit, ok := gzipCache.entries[key]; ok {
			gzipCache.mu.Unlock()
			return hit, true
		}
		if exp, ok := gzipCache.negative[key]; ok && time.Now().Before(exp) {
			gzipCache.mu.Unlock()
			return nil, false
		}
		if !time.Now().Before(waitDeadline) {
			// Per-request wait budget spent on an earlier
			// encoding (round 39 low): serve plain/406
			// instead of starting a second full wait.
			gzipCache.mu.Unlock()
			return nil, false
		}
		if call, ok := gzipCache.inflight[key]; ok {
			// Another goroutine is compressing this
			// exact asset; wait for its result
			// instead of duplicating the work.
			gzipCache.mu.Unlock()
			waitTimer := time.NewTimer(time.Until(waitDeadline))
			select {
			case <-waitTimer.C:
				return nil, false
			case <-call.done:
				waitTimer.Stop()
				if call.aborted && ctx.Err() == nil {
					// Leader aborted on the
					// semaphore (its client left):
					// retry as/for a new leader
					// rather than serving plain
					// -- or 406 to an
					// identity-refusing client --
					// for someone else's cancel.
					// Round 37 low: no attempt cap --
					// five aborted leaders in a row
					// previously exhausted the waiter
					// into a spurious 406 for an
					// identity-refusing client whose
					// own ctx was fine. The waiter's
					// ctx bounds the loop; each pass
					// requires a leader to have
					// aborted, so it cannot spin.
					continue
				}
				return call.data, call.ok
			case <-ctx.Done():
				waitTimer.Stop()
				return nil, false
			}
		}
		call := &gzipCall{done: make(chan struct{})}
		gzipCache.inflight[key] = call
		gzipCache.mu.Unlock()

		var data []byte
		var result compressResult
		semTimer := time.NewTimer(time.Until(waitDeadline))
		select {
		case compressSem <- struct{}{}:
			semTimer.Stop()
			data, result = compressStaticFile(path, info, encoding)
			<-compressSem
		case <-semTimer.C:
			result = compressAborted
		case <-ctx.Done():
			semTimer.Stop()
			result = compressAborted
		}
		ok := result == compressOK

		gzipCache.mu.Lock()
		delete(gzipCache.inflight, key)
		if ok {
			gzipCache.storeLocked(key, data)
			delete(gzipCache.negative, key)
		} else if result == compressIncompressible {
			gzipCache.storeNegativeTTLLocked(key, gzipNegativeLongTTL)
		} else if result != compressAborted {
			gzipCache.storeNegativeLocked(key)
		}
		call.data, call.ok = data, ok
		call.aborted = result == compressAborted
		close(call.done)
		gzipCache.mu.Unlock()
		return data, ok
	}
}

// storeNegativeLocked records a failed compression for
// gzipNegativeTTL, pruning expired entries and bounding the map.
// Caller holds mu.
func (c *gzipCacheT) storeNegativeLocked(key gzipCacheKey) {
	c.storeNegativeTTLLocked(key, gzipNegativeTTL)
}

func (c *gzipCacheT) storeNegativeTTLLocked(key gzipCacheKey, ttl time.Duration) {
	if c.negative == nil {
		c.negative = make(map[gzipCacheKey]time.Time)
	}
	now := time.Now()
	if len(c.negative) >= gzipNegativeMax {
		for k, exp := range c.negative {
			if now.After(exp) {
				delete(c.negative, k)
			}
		}
		if len(c.negative) >= gzipNegativeMax {
			// Still full of live entries: drop them all
			// rather than grow unbounded — worst case a
			// few assets re-compress once.
			clear(c.negative)
		}
	}
	c.negative[key] = now.Add(ttl)
}

// storeLocked inserts data under key, evicting oldest entries
// until both bounds hold. A single entry larger than the byte
// bound is served but never retained. Caller holds mu.
func (c *gzipCacheT) storeLocked(key gzipCacheKey, data []byte) {
	if len(data) > gzipCacheMaxBytes {
		return
	}
	if old, ok := c.entries[key]; ok {
		c.bytes -= len(old)
	} else {
		c.order = append(c.order, key)
	}
	c.entries[key] = data
	c.bytes += len(data)
	for len(c.order) > 0 &&
		(len(c.entries) > gzipCacheMaxEntries || c.bytes > gzipCacheMaxBytes) {
		oldest := c.order[0]
		c.order = c.order[1:]
		if evicted, ok := c.entries[oldest]; ok {
			delete(c.entries, oldest)
			c.bytes -= len(evicted)
		}
	}
}

// evict removes one entry with full accounting (bytes +
// FIFO order + negative), for tests that must not
// pollute the global cache accounting (round 37 low:
// deleting entries[key] directly left bytes/order
// counting a phantom entry).
func (c *gzipCacheT) evict(key gzipCacheKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if data, ok := c.entries[key]; ok {
		delete(c.entries, key)
		c.bytes -= len(data)
		for i, k := range c.order {
			if k == key {
				c.order = append(c.order[:i], c.order[i+1:]...)
				break
			}
		}
	}
	delete(c.negative, key)
}

// compressStaticFile reads and gzips path, validating that the
// bytes read are exactly the file version want describes (size +
// mtime, i.e. the cache key, and the version whose content hash
// is the ETag the caller will serve them under) — round 9 M10.
// Stat before and after a bounded read;
// a truncated, grown, or replaced-mid-read file is never cached
// or served under the old ETag (the caller falls back to plain
// ServeContent on its already-open file). One bounded re-read
// covers a transient mid-deploy flip; a persistent mismatch
// fails (and is negative-cached briefly by the caller).
type compressResult int

const (
	compressOK compressResult = iota
	compressIncompressible
	compressFailed
	compressAborted
)

func compressStaticFile(path string, want os.FileInfo, encoding string) ([]byte, compressResult) {
	if want.Size() < 0 || want.Size() > gzipMaxRawBytes {
		return nil, compressIncompressible
	}
	var data []byte
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.Open(path)
		if err != nil {
			return nil, compressFailed
		}
		before, err := f.Stat()
		if err != nil || before.IsDir() ||
			before.Size() != want.Size() ||
			!before.ModTime().Equal(want.ModTime()) {
			_ = f.Close()
			return nil, compressFailed
		}
		// Bounded: exactly want.Size()+1 at most, so a file
		// growing under us cannot balloon memory; the +1
		// detects growth past the promised size.
		data, err = io.ReadAll(io.LimitReader(f, want.Size()+1))
		after, serr := f.Stat()
		_ = f.Close()
		if err != nil || serr != nil {
			return nil, compressFailed
		}
		if int64(len(data)) == want.Size() &&
			after.Size() == before.Size() &&
			after.ModTime().Equal(before.ModTime()) {
			break
		}
		if attempt == 1 {
			return nil, compressFailed // truncated/mismatch: never cache
		}
		data = nil
	}
	if int64(len(data)) != want.Size() {
		return nil, compressFailed
	}
	var buf bytes.Buffer
	buf.Grow(len(data) / 3)
	if encoding == "br" {
		// Quality 11 always (round 36 low, deterministic
		// bytes under the strong ETag): one-time cost per
		// asset version, cached; panel assets are a few
		// hundred KB.
		bw := brotli.NewWriterLevel(&buf, 11)
		if _, err := bw.Write(data); err != nil {
			return nil, compressFailed
		}
		if err := bw.Close(); err != nil {
			return nil, compressFailed
		}
	} else {
		zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if err != nil {
			return nil, compressFailed
		}
		if _, err := zw.Write(data); err != nil {
			return nil, compressFailed
		}
		if err := zw.Close(); err != nil {
			return nil, compressFailed
		}
	}
	if buf.Len() >= len(data) {
		return nil, compressIncompressible
	}
	return buf.Bytes(), compressOK
}

// acceptEncodingScanBudget bounds how much of Accept-Encoding
// acceptsGzip examines. Real browsers send ~50 bytes; the static
// routes are unauthenticated and flood-exempt, and the server
// accepts up to 64KiB of headers, so an unbounded parse (with a
// Split allocation per token) was free CPU/memory churn per
// request. Work is capped at this many bytes no matter how
// large the header is.
const acceptEncodingScanBudget = 1024

// acceptsGzip parses Accept-Encoding properly: coding tokens are
// case-insensitive, q-values decide acceptability (q=0, q=0.0 and
// q=0.000 all refuse; the old substring check also refused
// q=0.5), "*" matches gzip only when no explicit gzip/x-gzip
// token is present (an explicit "gzip;q=0" beats "*;q=1"), and
// repeated headers are combined. A token with an unparseable or
// out-of-range q is treated as refused — never guess an encoding
// the client may not decode.
//
// The first explicit gzip/x-gzip token decides the answer, so
// it returns immediately without scanning the rest. A wildcard
// verdict is only trusted when the whole header fit in the scan
// budget: an explicit refusal could hide past the cutoff, and
// plain is always a safe answer. The scan itself is
// allocation-free (substring views + EqualFold, no Split).
func acceptsGzip(r *http.Request) bool {
	_, gzipQ, _ := parseAcceptEncoding(r)
	return gzipQ > 0
}

// parseAcceptEncoding returns the q-values for br and gzip
// (round 34). Same rules as the old acceptsGzip, generalized:
// first explicit token per coding decides it (x-gzip counts
// as gzip), "*" covers codings with no explicit token, an
// unparseable q refuses, and a wildcard verdict is only
// trusted when the whole header fit the scan budget (an
// explicit refusal could hide past the cutoff; explicit
// verdicts already seen stand, the unseen coding is refused
// rather than guessed).
// parseAcceptEncoding also reports identityRefused
// (round 35 low): "identity;q=0", or "*;q=0" with no
// explicit identity token, means the plain representation
// is NOT acceptable (RFC 9110) -- serving it anyway (the
// old behaviour) violates the client's explicit refusal;
// the caller answers 406 when no compressed variant is
// acceptable/available either.
func parseAcceptEncoding(r *http.Request) (brQ, gzipQ float64, identityRefused bool) {
	budget := acceptEncodingScanBudget
	wildcardQ := -1.0
	identityQ := -1.0
	brSeen, gzipSeen, identitySeen := false, false, false
	truncatedAny := false
	defer func() {
		switch {
		case identitySeen:
			identityRefused = identityQ == 0
		case wildcardQ == 0 && !truncatedAny:
			// "*;q=0" refuses identity too, unless an
			// explicit identity token could hide past
			// the scan budget.
			identityRefused = true
		}
	}()
	headers := r.Header.Values("Accept-Encoding")
	for hi, header := range headers {
		truncated := false
		if len(header) > budget {
			header = header[:budget]
			truncated = true
		}
		budget -= len(header)
		for len(header) > 0 {
			part := header
			terminated := false
			if i := strings.IndexByte(header, ','); i >= 0 {
				part, header = header[:i], header[i+1:]
				terminated = true
			} else {
				header = ""
			}
			if truncated && !terminated {
				break
			}
			token, params := part, ""
			if i := strings.IndexByte(part, ';'); i >= 0 {
				token, params = part[:i], part[i+1:]
			}
			token = strings.TrimSpace(token)
			isBR := strings.EqualFold(token, "br")
			isGzip := strings.EqualFold(token, "gzip") ||
				strings.EqualFold(token, "x-gzip")
			isIdentity := strings.EqualFold(token, "identity")
			if !isBR && !isGzip && !isIdentity && token != "*" {
				continue
			}
			q := acceptEncodingQ(params)
			switch {
			case isBR:
				if !brSeen {
					brSeen, brQ = true, q
				}
			case isGzip:
				if !gzipSeen {
					gzipSeen, gzipQ = true, q
				}
			case isIdentity:
				if !identitySeen {
					identitySeen, identityQ = true, q
				}
			default:
				if wildcardQ < 0 {
					wildcardQ = q
				}
			}
			if brSeen && gzipSeen && identitySeen {
				return brQ, gzipQ, false
			}
		}
		if truncated || (budget <= 0 && hi < len(headers)-1) {
			// Unexamined header remains: explicit
			// verdicts stand, unseen codings refuse.
			truncatedAny = true
			if !brSeen {
				brQ = 0
			}
			if !gzipSeen {
				gzipQ = 0
			}
			return brQ, gzipQ, false
		}
	}
	if !brSeen && wildcardQ > 0 {
		brQ = wildcardQ
	}
	if !gzipSeen && wildcardQ > 0 {
		gzipQ = wildcardQ
	}
	return brQ, gzipQ, false
}

// preferredEncodings orders the content encodings to try:
// higher q first, brotli winning ties (round 34).
func preferredEncodings(r *http.Request) []string {
	brQ, gzipQ, _ := parseAcceptEncoding(r)
	switch {
	case brQ > 0 && gzipQ > 0:
		if gzipQ > brQ {
			return []string{"gzip", "br"}
		}
		return []string{"br", "gzip"}
	case brQ > 0:
		return []string{"br"}
	case gzipQ > 0:
		return []string{"gzip"}
	}
	return nil
}

// acceptEncodingQ extracts the q-value from one token's
// ";name=value" parameter tail. No q parameter means q=1; an
// unparseable or out-of-range q means refused (0), matching the
// previous parser (including last-q-wins, invalid-q-breaks).
func acceptEncodingQ(params string) float64 {
	q := 1.0
	for len(params) > 0 {
		param := params
		if i := strings.IndexByte(params, ';'); i >= 0 {
			param, params = params[:i], params[i+1:]
		} else {
			params = ""
		}
		name, value, found := strings.Cut(strings.TrimSpace(param), "=")
		if !found || !strings.EqualFold(strings.TrimSpace(name), "q") {
			continue
		}
		parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		// Round 37 low: ParseFloat accepts "NaN", and
		// every NaN comparison is false, so identity;q=NaN
		// slipped past the range check as a NaN q-value
		// (neither refused nor accepted downstream).
		if err != nil || parsed != parsed || parsed < 0 || parsed > 1 {
			return 0
		}
		q = parsed
	}
	return q
}

// assetCacheControl is the Cache-Control for app.js/style.css/
// theme-init.js: a numeric ?v= cache-buster (the form index.html
// emits, bumped on every deploy that changes the asset) makes the
// URL content-addressed in practice, so it may be cached
// immutably for a year and repeat panel loads skip even the ETag
// revalidation. Private, not public: the v value is
// client-chosen, and a shared cache must not let a pre-requested
// future ?v= pin today's bytes under tomorrow's version URL for
// everyone. Unversioned or non-numeric-v requests keep the short
// revalidating lifetime.
func assetCacheControl(r *http.Request) string {
	v := r.URL.Query().Get("v")
	if v != "" && len(v) <= 10 {
		numeric := true
		for i := 0; i < len(v); i++ {
			if v[i] < '0' || v[i] > '9' {
				numeric = false
				break
			}
		}
		if numeric {
			return "private, max-age=31536000, immutable"
		}
	}
	return "public, max-age=3600, must-revalidate"
}

// etagListContains reports whether an ETag list header
// (If-None-Match / If-Match) contains "*" or one of etags,
// scanning a bounded prefix without splitting/allocating: the
// static routes are unauthenticated and headers may be 64KiB,
// so an unbounded Split per request was free churn. A match
// hiding past the budget simply answers false — for
// If-None-Match that is a 200 (always correct, just uncached);
// for If-Match it is a 412, the safe direction for a
// precondition the client explicitly demanded. weakOK applies
// weak comparison (W/ prefix ignored, If-None-Match); strong
// comparison (If-Match) never matches a weak candidate.
func etagListContains(headers []string, weakOK bool, etags ...string) bool {
	const scanBudget = 4096
	const maxCandidates = 64
	budget := scanBudget
	candidates := 0
	for _, header := range headers {
		for len(header) > 0 && budget > 0 && candidates < maxCandidates {
			part := header
			terminated := false
			if i := strings.IndexByte(header, ','); i >= 0 {
				part, header = header[:i], header[i+1:]
				terminated = true
			} else {
				header = ""
			}
			if len(part) > budget {
				// Candidate straddles the cutoff: its tail
				// is unexamined, never decide from it.
				return false
			}
			budget -= len(part) + 1
			candidates++
			candidate := strings.TrimSpace(part)
			if candidate == "" {
				// An empty list element (e.g. If-Match: ",")
				// must never match the empty-string sentinel
				// callers pass for "no such variant" (round 13
				// low: it previously satisfied If-Match on
				// Range requests, where the gzip ETag is
				// passed as "").
				if !terminated {
					break
				}
				continue
			}
			if strings.HasPrefix(candidate, "W/") {
				if !weakOK {
					if !terminated {
						break
					}
					continue
				}
				candidate = strings.TrimSpace(candidate[len("W/"):])
			}
			if candidate == "*" {
				return true
			}
			for _, etag := range etags {
				if etag != "" && candidate == etag {
					return true
				}
			}
			if !terminated {
				break
			}
		}
		if budget <= 0 || candidates >= maxCandidates {
			return false
		}
	}
	return false
}

func ifNoneMatch(r *http.Request, etag string) bool {
	return etagListContains(r.Header.Values("If-None-Match"), true, etag)
}

// staticPreconditionFailed evaluates the If-Match /
// If-Unmodified-Since preconditions (RFC 9110 §13.2.2 order:
// If-Match first; If-Unmodified-Since only when If-Match is
// absent) that must gate EVERY response variant — including
// the If-Modified-Since / If-None-Match 304 shortcuts, which
// previously answered 304 to a client whose If-Match had
// already failed (round 11; the plain ServeContent path
// checked them, the gzip/304 shortcuts did not). If-Match is
// strong comparison against either variant ETag: both name
// the same file version, and which encoding this request
// negotiates must not fail a version precondition the client
// proved against the other variant.
func staticPreconditionFailed(r *http.Request, modTime time.Time, etags ...string) bool {
	if values := r.Header.Values("If-Match"); len(values) > 0 {
		return !etagListContains(values, false, etags...)
	}
	if ius := r.Header.Get("If-Unmodified-Since"); ius != "" {
		if t, err := http.ParseTime(ius); err == nil &&
			!modTime.Before(t.Add(time.Second)) {
			return true
		}
	}
	return false
}

// gzipVariantKnown peeks at the gzip cache without compressing:
// known reports whether the variant this asset version will
// serve is already decided (cached gzip bytes, or a live
// negative entry), gzipped which one. Used to put a
// variant-correct ETag on an If-Modified-Since 304 (round 11).
func gzipVariantKnown(path string, info os.FileInfo) (known, gzipped bool) {
	return compressedVariantKnown(path, info, "gzip")
}

func compressedVariantKnown(path string, info os.FileInfo, encoding string) (known, compressed bool) {
	key := compressedCacheKeyFor(path, info, encoding)
	gzipCache.mu.Lock()
	defer gzipCache.mu.Unlock()
	if _, ok := gzipCache.entries[key]; ok {
		return true, true
	}
	if exp, ok := gzipCache.negative[key]; ok && time.Now().Before(exp) {
		return true, false
	}
	return false, false
}

// compressedVariantCached peeks at cached compressed bytes
// without compressing or waiting: the cold-load path serves
// a cached variant (or computes gzip / serves plain)
// instead of blocking on quality-11 brotli.
func compressedVariantCached(path string, info os.FileInfo, encoding string) ([]byte, bool) {
	key := compressedCacheKeyFor(path, info, encoding)
	gzipCache.mu.Lock()
	defer gzipCache.mu.Unlock()
	data, ok := gzipCache.entries[key]
	return data, ok
}

// kickBackgroundCompression starts compressing one variant
// in the background if it is not already cached, known
// incompressible, in flight, or warming. Singleflight in
// compressedStaticCtx dedupes the work itself; the warming
// mark dedupes the goroutines, so an unauthenticated cold
// burst cannot fan out into a waiter per request. The
// background call is bounded by compressWaitTimeout like
// any other, and a later request re-kicks if it aborted.
func kickBackgroundCompression(path string, info os.FileInfo, encoding string) {
	if !compressibleStaticExt(path) {
		return
	}
	key := compressedCacheKeyFor(path, info, encoding)
	gzipCache.mu.Lock()
	if gzipCache.warming == nil {
		gzipCache.warming = make(map[gzipCacheKey]bool)
	}
	if _, ok := gzipCache.entries[key]; ok || gzipCache.warming[key] {
		gzipCache.mu.Unlock()
		return
	}
	if _, ok := gzipCache.inflight[key]; ok {
		gzipCache.mu.Unlock()
		return
	}
	if exp, ok := gzipCache.negative[key]; ok && time.Now().Before(exp) {
		gzipCache.mu.Unlock()
		return
	}
	gzipCache.warming[key] = true
	gzipCache.mu.Unlock()
	go func() {
		defer func() {
			gzipCache.mu.Lock()
			delete(gzipCache.warming, key)
			gzipCache.mu.Unlock()
		}()
		compressedStaticCtx(context.Background(), path, info, encoding)
	}()
}

// etagCache holds content-hash ETag bases keyed by
// path+size+mtime, like the compression cache. A strong
// ETag must name the bytes, not the clock: size+mtime
// collides across a redeploy that preserves timestamps
// (tar extraction) with a same-size edit, and under
// Cache-Control: immutable a year that collision is never
// revalidated. Hashing is once per asset version (panel
// assets are a few hundred KB; WarmStaticAssets pre-fills
// it), then a map hit per request. Bounded by clearing at
// gzipCacheMaxEntries: keys only multiply across deploys.
var etagCache = struct {
	mu      sync.Mutex
	entries map[gzipCacheKey]string
}{entries: make(map[gzipCacheKey]string)}

// staticETagBase returns the strong-ETag base for one asset
// version: the first 128 bits of its SHA-256, hex. It reads
// the already-open f (validating size+mtime afterwards, so
// a mid-read replace is never labelled with the old
// version's hash) and seeks back for ServeContent. Assets
// over the compression size cap, and any read/validation
// failure, fall back to the old size+mtime base -- still a
// usable validator, just not content-derived.
func staticETagBase(path string, info os.FileInfo, f *os.File) string {
	fallback := fmt.Sprintf("%x-%x", info.Size(), info.ModTime().UnixNano())
	if info.Size() < 0 || info.Size() > gzipMaxRawBytes {
		return fallback
	}
	key := compressedCacheKeyFor(path, info, "")
	etagCache.mu.Lock()
	if base, ok := etagCache.entries[key]; ok {
		etagCache.mu.Unlock()
		return base
	}
	etagCache.mu.Unlock()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fallback
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, info.Size()+1))
	_, _ = f.Seek(0, io.SeekStart)
	if err != nil || n != info.Size() {
		return fallback
	}
	after, err := f.Stat()
	if err != nil || after.Size() != info.Size() ||
		!after.ModTime().Equal(info.ModTime()) {
		return fallback
	}
	base := hex.EncodeToString(h.Sum(nil))[:32]
	etagCache.mu.Lock()
	if len(etagCache.entries) >= gzipCacheMaxEntries {
		clear(etagCache.entries)
	}
	etagCache.entries[key] = base
	etagCache.mu.Unlock()
	return base
}

// serveStaticFile serves one file from the static directory with an ETag
// and the given Cache-Control, honouring If-None-Match / If-Modified-Since
// (via http.ServeContent) so repeat panel loads revalidate cheaply instead
// of re-downloading app.js/style.css — or, worse, running a stale cached
// script against a newer API. Text assets are gzip-encoded when the
// client accepts it (Range requests keep the plain ServeContent path).
func serveStaticFile(w http.ResponseWriter, r *http.Request, path, cacheControl string) {
	f, err := os.Open(path)
	if err != nil {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(jsonWriteTimeout))
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(jsonWriteTimeout))
		http.NotFound(w, r)
		return
	}
	// Decide the variant (and its ETag) from the request alone
	// and answer If-None-Match BEFORE compressing: a
	// revalidation hit previously still paid a cold-cache
	// BestCompression of app.js just to learn the ETag it was
	// about to 304. The one case this cannot 304 is a plain
	// ETag presented by a gzip-accepting client for an asset
	// that turns out incompressible — it falls through to a
	// plain 200 below, which is correct, just uncached.
	// Round 34: brotli preferred, gzip fallback, identity
	// last -- negotiated by q-value, each variant with its
	// own ETag. Range requests keep the plain ServeContent
	// path (ranges over a compressed representation would
	// need the compressed bytes addressed, which panel
	// clients never ask for).
	_, _, identityRefused := parseAcceptEncoding(r)
	var encodings []string
	if compressibleStaticExt(path) {
		encodings = preferredEncodings(r)
	}
	if r.Header.Get("Range") != "" && !identityRefused {
		// Range requests keep the plain ServeContent
		// path -- unless identity is refused, in which
		// case Range is ignored and a compressed full
		// body serves instead (round 35 low).
		encodings = nil
	}
	etagBase := staticETagBase(path, info, f)
	plainETag := fmt.Sprintf("\"%s\"", etagBase)
	etagFor := func(encoding string) string {
		return fmt.Sprintf("\"%s-%s\"", etagBase, encoding)
	}
	etag := plainETag
	if len(encodings) > 0 {
		etag = etagFor(encodings[0])
	}
	h := w.Header()
	h.Set("ETag", etag)
	h.Set("Cache-Control", cacheControl)
	h.Add("Vary", "Accept-Encoding")
	h.Set("Last-Modified", info.ModTime().UTC().Format(http.TimeFormat))
	// If-Match / If-Unmodified-Since gate every variant,
	// 304 shortcuts included (round 11). If-Match accepts
	// any variant ETag of this file version (which encoding
	// this request negotiates must not fail a version
	// precondition proved against another variant), except
	// on Range requests, which serve the PLAIN variant and
	// where ServeContent re-checks If-Match against the
	// plain ETag in the header.
	precondETags := []string{plainETag}
	if r.Header.Get("Range") == "" || identityRefused {
		for _, enc := range []string{"br", "gzip"} {
			precondETags = append(precondETags, etagFor(enc))
		}
	}
	// write412 answers 412 without representation
	// headers (round 37 low, same rule as write406
	// below): a 412 carrying the variant ETag and
	// Cache-Control: immutable could be cached as if
	// it were the asset.
	write412 := func() {
		h.Del("ETag")
		h.Del("Last-Modified")
		h.Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusPreconditionFailed)
	}
	if staticPreconditionFailed(r, info.ModTime(), precondETags...) {
		write412()
		return
	}
	// write406 answers 406 without inheriting the
	// representation headers set above (round 36 low):
	// a 406 carrying Cache-Control: immutable and the
	// plain ETag could be cached as if it were the
	// asset. No ETag, no Last-Modified, no-store.
	write406 := func() {
		h.Del("ETag")
		h.Del("Last-Modified")
		h.Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNotAcceptable)
	}
	// knownServingVariant is the variant that would
	// serve from cache knowledge alone: (encoding,
	// true) for a known compressed variant, ("", true)
	// when every preference is known-incompressible so
	// plain would serve, ("", false) when undecided.
	knownServingVariant := func() (string, bool) {
		for _, enc := range encodings {
			known, compressed := compressedVariantKnown(path, info, enc)
			if known && compressed {
				return enc, true
			}
			if !known {
				return "", false
			}
		}
		return "", true
	}
	knownCompressedVariant := func() string {
		enc, _ := knownServingVariant()
		return enc
	}
	if identityRefused && len(encodings) == 0 {
		// No acceptable representation (round 35 low).
		write406()
		return
	}
	// Round 36 low + round 37 low: an early 304 may
	// only claim the variant that would actually
	// serve. Previously only the identity-refused
	// case was guarded: a client presenting the
	// preferred encoding's ETag got a 304 claiming
	// that variant even when it would turn out
	// incompressible and a different variant (or
	// plain) would serve. Only a cache-known serving
	// variant may 304 early; otherwise fall through
	// to compression and let the post-compression
	// check / 406 decide.
	inmETag := etag
	inmAllowed := true
	if len(encodings) > 0 {
		if known, decided := knownServingVariant(); decided {
			if known != "" {
				inmETag = etagFor(known)
			} else if identityRefused {
				inmAllowed = false // would 406, never 304
			} else {
				inmETag = plainETag
			}
		} else {
			inmAllowed = false
		}
	}
	if inmAllowed && ifNoneMatch(r, inmETag) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			write412()
			return
		}
		// Round 38 low: the 304 must carry the ETag of
		// the variant that would actually serve
		// (inmETag), not the preferred-encoding ETag
		// set above -- when the preferred variant was
		// known-incompressible, the response claimed a
		// variant the client never revalidated.
		h.Set("ETag", inmETag)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	// If-Modified-Since (round 10): answered before
	// compressing, second-precision like ServeContent,
	// ignored when If-None-Match is present.
	// Same 406-variant guard for IMS (round 36 low):
	// identity refused + no cache-known compressed
	// variant means no early 304 (the old code could
	// claim the plain ETag here for a request that
	// would 406).
	imsAllowed := !identityRefused || knownCompressedVariant() != ""
	if imsAllowed && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		r.Header.Get("If-None-Match") == "" {
		if ims := r.Header.Get("If-Modified-Since"); ims != "" {
			if t, err := http.ParseTime(ims); err == nil &&
				info.ModTime().Before(t.Add(time.Second)) {
				// Variant-correct ETag (round 11,
				// generalized round 34): only claim a
				// compressed ETag when the cache
				// already knows those bytes exist;
				// claim plain when every preferred
				// encoding is known-incompressible;
				// otherwise omit ETag rather than
				// guess or pay a cold compression to
				// label a 304.
				if len(encodings) > 0 {
					decided := false
					for _, enc := range encodings {
						if known, compressed := compressedVariantKnown(path, info, enc); known && compressed {
							h.Set("ETag", etagFor(enc))
							decided = true
							break
						} else if !known {
							break
						}
						// known-incompressible: the
						// next preference would serve.
						if enc == encodings[len(encodings)-1] {
							h.Set("ETag", plainETag)
							decided = true
						}
					}
					if !decided {
						h.Del("ETag")
					}
				}
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}
	var compData []byte
	compEncoding := ""
	// One compression-wait deadline for the whole request
	// (round 39 low), shared across br/gzip attempts.
	compressDeadline := time.Now().Add(compressWaitTimeout)
	// Cached variants serve in preference order (warm
	// brotli still wins). A COLD brotli variant, though,
	// must not block the request on quality-11 compression
	// when the client also accepts gzip or identity: serve
	// gzip (computed now -- far cheaper) or plain
	// immediately and let brotli finish in the background
	// for the next request. Brotli is only computed
	// synchronously when it is the sole acceptable
	// representation (identity refused and no gzip), or as
	// the last resort when identity is refused and gzip
	// turned out incompressible/unavailable.
	for _, enc := range encodings {
		if data, ok := compressedVariantCached(path, info, enc); ok {
			compData, compEncoding = data, enc
			break
		}
	}
	if compEncoding == "" && len(encodings) > 0 {
		hasBrotli, hasGzip := false, false
		for _, enc := range encodings {
			hasBrotli = hasBrotli || enc == "br"
			hasGzip = hasGzip || enc == "gzip"
		}
		deferBrotli := hasBrotli && (!identityRefused || hasGzip)
		if deferBrotli {
			kickBackgroundCompression(path, info, "br")
		}
		for _, enc := range encodings {
			if enc == "br" && deferBrotli {
				continue
			}
			if data, ok := compressedStaticCtxDeadline(r.Context(), path, info, enc, compressDeadline); ok {
				compData, compEncoding = data, enc
				break
			}
		}
		if compEncoding == "" && deferBrotli && identityRefused {
			// Identity refused and the synchronous gzip
			// attempt failed: brotli is the only
			// acceptable representation left, so wait
			// for it (joining the background call's
			// singleflight) instead of answering 406.
			if data, ok := compressedStaticCtxDeadline(r.Context(), path, info, "br", compressDeadline); ok {
				compData, compEncoding = data, "br"
			}
		}
	}
	if compEncoding != "" &&
		(r.Method == http.MethodGet || r.Method == http.MethodHead) {
		// Post-compression revalidation (round 36 low):
		// the variant that will actually serve is now
		// known, so If-None-Match / If-Modified-Since
		// can 304 against IT -- including the
		// identity-refused case deferred above.
		notModified := ifNoneMatch(r, etagFor(compEncoding))
		if !notModified && r.Header.Get("If-None-Match") == "" {
			if ims := r.Header.Get("If-Modified-Since"); ims != "" {
				if t, err := http.ParseTime(ims); err == nil &&
					info.ModTime().Before(t.Add(time.Second)) {
					notModified = true
				}
			}
		}
		if notModified {
			h.Set("ETag", etagFor(compEncoding))
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	if len(encodings) > 0 && compEncoding == "" {
		if identityRefused {
			// Compressed variants unavailable and
			// identity explicitly refused: 406, never
			// the refused plain body.
			write406()
			return
		}
		// Incompressible/unreadable in every accepted
		// encoding: plain is what ServeContent sends.
		h.Set("ETag", plainETag)
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(60 * time.Second))
	if compEncoding != "" {
		h.Set("ETag", etagFor(compEncoding))
		h.Set("Content-Encoding", compEncoding)
		h.Set("Content-Length", strconv.Itoa(len(compData)))
		switch strings.ToLower(filepath.Ext(path)) {
		case ".js":
			h.Set("Content-Type", "text/javascript; charset=utf-8")
		case ".css":
			h.Set("Content-Type", "text/css; charset=utf-8")
		case ".html":
			h.Set("Content-Type", "text/html; charset=utf-8")
		case ".svg":
			h.Set("Content-Type", "image/svg+xml")
		case ".woff2":
			h.Set("Content-Type", "font/woff2")
		}
		if r.Method != http.MethodHead {
			_, _ = w.Write(compData)
		}
		return
	}
	// Round 38 low: a 416 (unsatisfiable Range) from
	// ServeContent must not carry the representation
	// ETag / immutable Cache-Control set above -- same
	// rule as 406/412. Round 39 low: the plain-fallback
	// 412 from ServeContent too (If-Match proved against
	// a compressed variant ETag, or If-None-Match on a
	// non-GET/HEAD request, re-judged by ServeContent
	// against the plain ETag after compression failed).
	// Wrap the writer to strip them on those statuses.
	http.ServeContent(&staticRangeWriter{ResponseWriter: w}, r,
		filepath.Base(path), info.ModTime(), f)
}

// staticRangeWriter strips representation headers on a
// 412/416 response (round 38 low, 412 round 39).
type staticRangeWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *staticRangeWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	if status == http.StatusRequestedRangeNotSatisfiable ||
		status == http.StatusPreconditionFailed {
		h := w.Header()
		h.Del("ETag")
		h.Del("Last-Modified")
		h.Set("Cache-Control", "no-store")
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *staticRangeWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.NewResponseController reach the
// underlying writer (write deadlines).
func (w *staticRangeWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// PanelHTML serves the only UI page at the root (/). The HTML shell is
// revalidated on every load (no-cache) so a deployed update — which bumps
// the ?v= asset URLs — takes effect immediately.
func PanelHTML(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !panelGate(cfg, w, r) {
			return
		}
		serveStaticFile(w, r, filepath.Join(cfg.StaticDir(), "index.html"), "no-cache")
	})
}

// AppJS serves the panel script from the same static directory as the page.
// It is referenced with a ?v= cache-buster: versioned URLs are
// immutable-cached, unversioned ones revalidate (assetCacheControl).
func AppJS(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !panelGate(cfg, w, r) {
			return
		}
		serveStaticFile(w, r, filepath.Join(cfg.StaticDir(), "app.js"),
			assetCacheControl(r))
	})
}

// Health reports liveness. Unauthenticated callers (Docker healthcheck,
// uptime monitors) learn only that the process is serving — account
// counts, reconnect state and root configuration are operational detail
// disclosed solely to a request carrying a valid admin session. Always
// 200 while serving so healthchecks do not flap on a degraded pool.
func Health(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Detail (account counts, RAM) is admin-only AND withheld
		// while the forced default-password change is pending: a
		// ChangeMe session gets the same minimal body as an
		// unauthenticated caller.
		if !middleware.IsAdminRequest(cfg, r) {
			writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok"})
			return
		}
		if mustChangeEffective(cfg) {
			// Minimal detail under the forced change, but journal
			// state is actionable (restart is the exit) and carries
			// no identifier, so an authenticated session sees it.
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":          "ok",
				"journal_pending": cfg.JournalPending(),
			})
			return
		}
		accounts := pool.Size()
		needingReconnect := pool.AccountsNeedingReconnect()
		rootConfigured := cfg.RootFolderID() != "" && cfg.RootFolderID() != rootPlaceholder
		// A dirty reload (last pool Load failed or installed a
		// degraded snapshot, retry pending) is degraded state
		// the dashboard/monitor should see, not only the
		// server log. Authenticated detail only, like the
		// account counts.
		loadStatus := pool.LoadStatus()
		reloadDirty := loadStatus.ReloadDirty
		status := "ok"
		if accounts == 0 || !rootConfigured || needingReconnect > 0 || reloadDirty {
			status = "degraded"
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":                     status,
			"accounts":                   accounts,
			"accounts_needing_reconnect": needingReconnect,
			"root_configured":            rootConfigured,
			"reload_dirty":               reloadDirty,
			"pool_reload_degraded":       loadStatus.Degraded,
			"memory_bytes":               processRSSBytes(),
			"journal_pending":            cfg.JournalPending(),
			"journal_cleanup_pending":    cfg.JournalCleanupPending(),
		})
	})
}

// processRSSBytes reports the process resident set size — the RAM
// the panel actually occupies on the server, shown in the dashboard
// corner pill. Linux reads /proc/self/statm; elsewhere it falls back
// to the Go runtime's total obtained memory.
func processRSSBytes() int64 {
	if data, err := os.ReadFile("/proc/self/statm"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 2 {
			if pages, err := strconv.ParseInt(fields[1], 10, 64); err == nil && pages > 0 {
				return pages * int64(os.Getpagesize())
			}
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return int64(ms.Sys)
}

// NotFoundAPI mirrors app.use('/api', 404 JSON).
func NotFoundAPI() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "Endpoint not found.")
	})
}

// NotFoundExpress mimics the Express default 404 page for non-API paths
// ("Cannot GET /foo", text/html).
func NotFoundExpress() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(jsonWriteTimeout))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("Cannot " + escapeHTML(r.Method) + " " + escapeHTML(safePath(r)) + ""))
	})
}

// safePath returns a plain renderable path for the Express-style 404.
func safePath(r *http.Request) string {
	p := r.URL.Path
	if p == "" {
		p = "/"
	}
	return p
}

// StaticFile serves the shared static assets (style.css, logo.png,
// theme-init.js, fonts) with ETag revalidation; style.css and
// theme-init.js are referenced with a ?v= cache-buster and get
// immutable caching when versioned (assetCacheControl). The HTML
// shell (PanelHTML) stays no-cache so a version bump is picked up.
func StaticFile(cfg *config.Config, name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveStaticFile(w, r, filepath.Join(cfg.StaticDir(), name),
			assetCacheControl(r))
	})
}

// WarmStaticAssets pre-compresses the critical panel
// assets (brotli + gzip) in the background at startup, so
// the first panel load does not pay cold compression of
// app.js, and pre-fills their content-hash ETags. Only the
// four assets every load needs are warmed:
// passphrase-check.js is lazy-loaded by app.js for the
// backup flow and logo.png is a few hundred bytes, so
// warming them (6 assets x 2 encodings of quality-11 /
// BestCompression CPU at every start) bought nothing; a
// cold request for either serves gzip/plain immediately
// and brotli follows in the background. The warmed jobs
// run in parallel, bounded by compressSem (2 at a time),
// instead of serially. Generic over the file contents:
// keyed by size+mtime, so a deploy that changes an asset
// simply re-warms the new version on the next start (and
// a mid-run change misses the cache and compresses on
// demand as before). Missing files are skipped. Fonts are
// woff2 (already compressed): not warmed, not
// outer-compressed.
func WarmStaticAssets(cfg *config.Config) {
	names := []string{
		"index.html", "app.js", "style.css", "theme-init.js",
	}
	go func() {
		var wg sync.WaitGroup
		for _, name := range names {
			path := filepath.Join(cfg.StaticDir(), name)
			info, err := os.Stat(path)
			if err != nil || info.IsDir() {
				continue
			}
			if f, err := os.Open(path); err == nil {
				staticETagBase(path, info, f)
				_ = f.Close()
			}
			for _, enc := range []string{"br", "gzip"} {
				wg.Add(1)
				go func() {
					defer wg.Done()
					compressedStaticCtx(context.Background(), path, info, enc)
				}()
			}
		}
		wg.Wait()
	}()
}
