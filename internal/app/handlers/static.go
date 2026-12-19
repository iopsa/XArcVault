package handlers

import (
	"bytes"
	"compress/gzip"
	"context"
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

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/drive"
	"xarcvault/internal/app/middleware"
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
	gzipCacheMaxEntries = 16
	gzipCacheMaxBytes   = 2 << 20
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
	gzipNegativeMax = 64
)

type gzipCall struct {
	done chan struct{}
	data []byte
	ok   bool
}

// gzipCacheKey identifies one asset version. A struct key
// (performance pass): the old fmt.Sprintf("%s|%d|%d", ...) key
// allocated on every static request, cache hit included.
type gzipCacheKey struct {
	path  string
	size  int64
	mtime int64 // UnixNano
}

func gzipCacheKeyFor(path string, info os.FileInfo) gzipCacheKey {
	return gzipCacheKey{path: path, size: info.Size(), mtime: info.ModTime().UnixNano()}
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
	if !compressibleStaticExt(path) {
		return nil, false
	}
	key := gzipCacheKeyFor(path, info)
	gzipCache.mu.Lock()
	if hit, ok := gzipCache.entries[key]; ok {
		gzipCache.mu.Unlock()
		return hit, true
	}
	if exp, ok := gzipCache.negative[key]; ok && time.Now().Before(exp) {
		gzipCache.mu.Unlock()
		return nil, false
	}
	if call, ok := gzipCache.inflight[key]; ok {
		// Another goroutine is compressing this exact asset;
		// wait for its result instead of duplicating the work.
		gzipCache.mu.Unlock()
		select {
		case <-call.done:
			return call.data, call.ok
		case <-ctx.Done():
			return nil, false
		}
	}
	call := &gzipCall{done: make(chan struct{})}
	gzipCache.inflight[key] = call
	gzipCache.mu.Unlock()

	data, ok := compressStaticFile(path, info)

	gzipCache.mu.Lock()
	delete(gzipCache.inflight, key)
	if ok {
		gzipCache.storeLocked(key, data)
		delete(gzipCache.negative, key)
	} else {
		gzipCache.storeNegativeLocked(key)
	}
	call.data, call.ok = data, ok
	close(call.done)
	gzipCache.mu.Unlock()
	return data, ok
}

// storeNegativeLocked records a failed compression for
// gzipNegativeTTL, pruning expired entries and bounding the map.
// Caller holds mu.
func (c *gzipCacheT) storeNegativeLocked(key gzipCacheKey) {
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
	c.negative[key] = now.Add(gzipNegativeTTL)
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

// compressStaticFile reads and gzips path, validating that the
// bytes read are exactly the file version want describes (size +
// mtime, i.e. the cache key / ETag the caller will serve them
// under) — round 9 M10. Stat before and after a bounded read;
// a truncated, grown, or replaced-mid-read file is never cached
// or served under the old ETag (the caller falls back to plain
// ServeContent on its already-open file). One bounded re-read
// covers a transient mid-deploy flip; a persistent mismatch
// fails (and is negative-cached briefly by the caller).
func compressStaticFile(path string, want os.FileInfo) ([]byte, bool) {
	if want.Size() < 0 || want.Size() > gzipMaxRawBytes {
		return nil, false
	}
	var data []byte
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.Open(path)
		if err != nil {
			return nil, false
		}
		before, err := f.Stat()
		if err != nil || before.IsDir() ||
			before.Size() != want.Size() ||
			!before.ModTime().Equal(want.ModTime()) {
			_ = f.Close()
			return nil, false
		}
		// Bounded: exactly want.Size()+1 at most, so a file
		// growing under us cannot balloon memory; the +1
		// detects growth past the promised size.
		data, err = io.ReadAll(io.LimitReader(f, want.Size()+1))
		after, serr := f.Stat()
		_ = f.Close()
		if err != nil || serr != nil {
			return nil, false
		}
		if int64(len(data)) == want.Size() &&
			after.Size() == before.Size() &&
			after.ModTime().Equal(before.ModTime()) {
			break
		}
		if attempt == 1 {
			return nil, false // truncated/mismatch: never cache
		}
		data = nil
	}
	if int64(len(data)) != want.Size() {
		return nil, false
	}
	var buf bytes.Buffer
	buf.Grow(len(data) / 3)
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, false
	}
	if _, err := zw.Write(data); err != nil {
		return nil, false
	}
	if err := zw.Close(); err != nil {
		return nil, false
	}
	if buf.Len() >= len(data) {
		return nil, false
	}
	return buf.Bytes(), true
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
	budget := acceptEncodingScanBudget
	wildcardQ := -1.0 // first "*" q; -1 = none seen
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
				// The final segment straddles the scan cutoff:
				// its tail is unexamined, so "gzip" here may
				// really be "gzip;q=0" past the budget. Never
				// decide from a truncated segment.
				break
			}
			token, params := part, ""
			if i := strings.IndexByte(part, ';'); i >= 0 {
				token, params = part[:i], part[i+1:]
			}
			token = strings.TrimSpace(token)
			isExplicit := strings.EqualFold(token, "gzip") ||
				strings.EqualFold(token, "x-gzip")
			if !isExplicit && token != "*" {
				continue
			}
			q := acceptEncodingQ(params)
			if isExplicit {
				return q > 0
			}
			if wildcardQ < 0 {
				wildcardQ = q
			}
		}
		if truncated || (budget <= 0 && hi < len(headers)-1) {
			// Unexamined header remains: a later explicit
			// refusal could override the wildcard, so do
			// not guess an encoding.
			return false
		}
	}
	return wildcardQ > 0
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
		if err != nil || parsed < 0 || parsed > 1 {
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
func staticPreconditionFailed(r *http.Request, plainETag, gzipETag string, modTime time.Time) bool {
	if values := r.Header.Values("If-Match"); len(values) > 0 {
		return !etagListContains(values, false, plainETag, gzipETag)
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
	key := gzipCacheKeyFor(path, info)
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
	wantGzip := r.Header.Get("Range") == "" && acceptsGzip(r) &&
		compressibleStaticExt(path)
	plainETag := fmt.Sprintf("\"%x-%x\"", info.Size(), info.ModTime().UnixNano())
	gzipETag := fmt.Sprintf("\"%x-%x-gzip\"", info.Size(), info.ModTime().UnixNano())
	etag := plainETag
	if wantGzip {
		etag = gzipETag
	}
	h := w.Header()
	h.Set("ETag", etag)
	h.Set("Cache-Control", cacheControl)
	h.Add("Vary", "Accept-Encoding")
	h.Set("Last-Modified", info.ModTime().UTC().Format(http.TimeFormat))
	// If-Match / If-Unmodified-Since gate every variant,
	// 304 shortcuts included (round 11): a failed
	// precondition is 412 even when If-Modified-Since or
	// If-None-Match would otherwise answer 304.
	// Range requests serve the PLAIN variant (ServeContent
	// re-checks If-Match against the plain ETag in the header):
	// a gzip-ETag If-Match must fail here consistently instead
	// of passing this gate and 412ing inside ServeContent
	// (round 12 low).
	precondGzipETag := gzipETag
	if r.Header.Get("Range") != "" {
		precondGzipETag = ""
	}
	if staticPreconditionFailed(r, plainETag, precondGzipETag, info.ModTime()) {
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	if ifNoneMatch(r, etag) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			// If-None-Match match on a state-changing
			// method is 412, not 304 (RFC 9110 §13.1.2).
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		w.WriteHeader(http.StatusNotModified)
		return
	}
	// If-Modified-Since (round 10): the gzip path previously
	// ignored it (only the plain ServeContent path honoured
	// it), so a date-only revalidation of a gzip variant paid
	// a full 200. Answered here, before compressing, with the
	// same second-precision rule ServeContent uses. Ignored
	// when If-None-Match is present (RFC 9110: the ETag
	// validator takes precedence) — that case was decided
	// above; a non-matching INM must not fall through to IMS.
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		r.Header.Get("If-None-Match") == "" {
		if ims := r.Header.Get("If-Modified-Since"); ims != "" {
			if t, err := http.ParseTime(ims); err == nil &&
				info.ModTime().Before(t.Add(time.Second)) {
				// Variant-correct ETag (round 11): IMS is
				// a date validator — it does not prove
				// which encoding the client holds, and
				// a gzip-accepting request for an asset
				// that turns out incompressible would
				// have served the PLAIN variant. Only
				// claim the gzip ETag when the cache
				// already knows gzip bytes exist for
				// this version; claim plain when a live
				// negative entry decides it; otherwise
				// omit ETag rather than guess (the
				// client keeps its cached variant and
				// validator untouched) — and never pay
				// a cold compression just to label a 304.
				if wantGzip {
					if known, gzipped := gzipVariantKnown(path, info); known {
						if !gzipped {
							h.Set("ETag", plainETag)
						}
					} else {
						h.Del("ETag")
					}
				}
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}
	gzipped := false
	var gzData []byte
	if wantGzip {
		gzData, gzipped = gzippedStaticCtx(r.Context(), path, info)
		if !gzipped {
			// Incompressible/unreadable: the plain variant
			// is what ServeContent sends, so its ETag is
			// the one the response must carry.
			h.Set("ETag", plainETag)
		}
	}
	// Static assets are small panel files, never long streams, so a
	// write deadline is safe here (unlike downloads) and stops a
	// stalled client pinning the connection forever.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(60 * time.Second))
	if gzipped {
		h.Set("Content-Encoding", "gzip")
		h.Set("Content-Length", strconv.Itoa(len(gzData)))
		// Content-Type from extension, matching ServeContent.
		switch strings.ToLower(filepath.Ext(path)) {
		case ".js":
			h.Set("Content-Type", "text/javascript; charset=utf-8")
		case ".css":
			h.Set("Content-Type", "text/css; charset=utf-8")
		case ".html":
			h.Set("Content-Type", "text/html; charset=utf-8")
		case ".svg":
			h.Set("Content-Type", "image/svg+xml")
		}
		if r.Method != http.MethodHead {
			_, _ = w.Write(gzData)
		}
		return
	}
	// ServeContent sets Content-Type from the extension, handles
	// If-Modified-Since and range requests, and streams the file.
	http.ServeContent(w, r, filepath.Base(path), info.ModTime(), f)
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

// StaticFile serves the shared static assets (style.css, favicon.svg,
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
