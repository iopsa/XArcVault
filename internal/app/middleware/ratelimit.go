package middleware

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limiter is a per-IP sliding-window rate limiter. Buckets are independent
// instances wired per route group in server.go (login, read, general write,
// and strict buckets for TOTP / backup / OAuth-validate / settings), and
// authenticated routes place the limiter AFTER auth so unauthenticated
// noise cannot burn the admin's budget — and cannot use 429-vs-401 as an
// oracle for whether a session is valid.
//
// Client identity is ClientIP (CF-Connecting-IP first when TRUST_CF_CONNECTING_IP=1, then exactly
// the rightmost X-Forwarded-For entry, honoured only from a loopback
// peer; see clientip.go), bucketed by clientBucketKey so IPv6 clients
// share one bucket per /64. Deployments whose proxy does not connect
// from loopback therefore share one bucket per proxy address; see
// README trust model.
type Limiter struct {
	max          int
	window       time.Duration
	message      string
	failuresOnly bool
	mu           sync.Mutex
	hits         map[string]*limiterBucket
	// gcQueue holds bucket keys in insertion order for amortized GC:
	// each record/reserve prunes a bounded number of queued keys instead
	// of scanning the whole map, so a flood of distinct IPs cannot turn
	// every request into an O(buckets) scan under the limiter mutex.
	gcQueue []string
	gcHead  int
	// inQueue tracks keys with a live gcQueue entry. Without it, a
	// bucket deleted (release, prune, cap reclaim) and recreated
	// before GC reached its stale entry was enqueued a second time,
	// and every duplicate requeued itself forever, wasting the
	// bounded GC budget on copies of the same key.
	inQueue map[string]bool
	// maxBuckets caps the bucket map (round 18): distinct client
	// IPs are attacker-controlled (IPv6 rotation, or many real
	// clients behind the trusted proxy), and amortized GC only
	// reclaims buckets after their window expires, so within a
	// window the map grew without bound. A new bucket arriving
	// at the cap first evicts expired buckets and takes the
	// reclaimed slot; only if every bucket is still live is the
	// new client denied (429) — evicting a live bucket would let
	// a flood flush the attacker's own recorded failures.
	// Existing buckets are never affected.
	maxBuckets int
	// lastFullScan/lastScanFreed throttle the reclaim scan at the
	// cap only when the previous scan freed nothing (every bucket
	// live): a flood of new IPs while full then stays O(1) per
	// request under the mutex instead of rescanning the whole map
	// each time. A scan that freed buckets is never throttled, so
	// expired buckets are evicted for new clients promptly.
	lastFullScan  time.Time
	lastScanFreed int
}

// limiterHit is one recorded request; weight > 1 lets expensive requests
// (a full download) consume more of the bucket than cheap ones (a Range
// seek) without recording synthetic duplicate hits.
type limiterHit struct {
	at     time.Time
	weight int
}

// limiterBucket is one client's sliding window. weight is the
// running sum of hits' weights, maintained on every append, prune
// and release: the previous shape re-summed the whole window on
// every reserve (up to ~600 hits for the download bucket) under
// the limiter mutex, which is exactly the lock a flood contends.
type limiterBucket struct {
	hits   []limiterHit
	weight int
}

// prune drops expired hits from the front, keeping weight exact.
func (b *limiterBucket) prune(now time.Time, window time.Duration) {
	i := 0
	for i < len(b.hits) && now.Sub(b.hits[i].at) > window {
		b.weight -= b.hits[i].weight
		i++
	}
	if i > 0 {
		// Zero the expired prefix so the backing array does not
		// pin timestamps past their window, then reslice.
		clear(b.hits[:i])
		b.hits = b.hits[i:]
	}
}

// limiterSlot identifies one reserved hit for release: timestamp
// plus weight, so two same-timestamp hits of different weights
// (a full download beside a range seek) release the right one.
type limiterSlot struct {
	at     time.Time
	weight int
}

// gcBudgetPerCall bounds how many queued buckets one limiter call prunes.
const gcBudgetPerCall = 64

const (
	// defaultMaxLimiterBuckets is the per-limiter bucket cap.
	// Generous for one admin panel (the admin plus proxy noise)
	// while bounding memory per bucket instance.
	defaultMaxLimiterBuckets = 8192
	// limiterFullScanInterval is the minimum gap between
	// expired-bucket reclaim scans while the map is at the cap.
	limiterFullScanInterval = time.Second
)

// NewLimiter builds a limiter. failuresOnly mirrors skipSuccessfulRequests:
// only responses with status >= 400 consume the budget, but slots are
// reserved atomically up front so parallel attempts stay bounded.
func NewLimiter(max int, window time.Duration, message string, failuresOnly bool) *Limiter {
	return &Limiter{
		max:          max,
		window:       window,
		message:      message,
		failuresOnly: failuresOnly,
		hits:         map[string]*limiterBucket{},
		inQueue:      map[string]bool{},
		maxBuckets:   defaultMaxLimiterBuckets,
	}
}

// NewFloodLimiter builds the light flood bucket for unauthenticated
// noise: static assets, 404s and 401s. It is failuresOnly, so
// successful responses (200 static/API, 206 range seeks, redirects)
// release their slot and only error responses (>= 400: 404 scans,
// unauthenticated API probing, method mismatches) consume the
// 300/min/IP budget. Wire it around the whole mux inside Wrap, e.g.
// in server.go:
//
//	flood := middleware.NewFloodLimiter()
//	return m.Wrap(flood.Wrap(mux))
//
// so its 429s still carry security headers. Preflights, host-check
// and CSRF rejections never reach this limiter; Wrap's rejection
// guard counts those in its own light bucket instead (see
// middleware.go). Route-specific limiters keep their stricter
// budgets on top of this.
func NewFloodLimiter() *Limiter {
	return NewLimiter(300, time.Minute, "Too many requests. Try again shortly.", true)
}

// Wrap enforces the limit around the next handler; every request costs 1.
func (l *Limiter) Wrap(next http.Handler) http.Handler {
	return l.wrap(next, nil)
}

// WrapWeighted enforces the limit with a per-request cost. It exists for
// the download bucket: a video player issuing many Range seeks must not
// burn the budget at the same rate as full-file downloads (see
// DownloadCost), while full downloads still count fully.
func (l *Limiter) WrapWeighted(next http.Handler, cost func(*http.Request) int) http.Handler {
	return l.wrap(next, cost)
}

// downloadFullCost is the price of a whole-file transfer in the
// weighted download bucket; downloadSpanUnit is the range span that
// costs 1 (spans price proportionally, capped at the full cost).
const (
	downloadFullCost = 10
	downloadSpanUnit = 4 << 20 // 4 MiB per unit, 40 MiB+ = full price
)

// DownloadCost prices a download request for the weighted bucket
// wired in server.go (max 600/min) by the bytes it can actually
// pull, not by the mere presence of a Range/inline marker:
//
//   - an explicit bounded range prices by its span (1 per
//     downloadSpanUnit, capped at full price), so small seeks stay
//     cheap and a 40 MiB+ span costs like a full download;
//   - an open-ended range ("bytes=0-", "bytes=N-") has no span bound
//     — it can pull the rest of the file — so it costs full price,
//     as does a suffix range priced by its suffix length;
//   - inline without a range costs full price: the inline text cap
//     only applies to text previews, and the limiter cannot know the
//     file's type/size, so an uncapped inline image/video/PDF must
//     not ride at seek price. Inline WITH a bounded range prices by
//     that span like any other range;
//   - no range and no inline is a full download.
//
// An unparseable Range costs full price (the handler still does pool
// lookup work before rejecting it).
func DownloadCost(r *http.Request) int {
	rangeHeader := strings.TrimSpace(r.Header.Get("Range"))
	if rangeHeader == "" {
		return downloadFullCost
	}
	span, bounded := rangeSpan(rangeHeader)
	if !bounded {
		return downloadFullCost
	}
	// Saturate before any arithmetic that can overflow: a span at
	// or past the full-price threshold (including a saturating
	// MaxInt64 span from "bytes=0-9223372036854775807") is full
	// price, never a wrapped-around cheap seek.
	if span >= downloadFullCost*downloadSpanUnit {
		return downloadFullCost
	}
	cost := int((span + downloadSpanUnit - 1) / downloadSpanUnit)
	if cost < 1 {
		cost = 1
	}
	return cost
}

// rangeSpan returns the byte span of a single "bytes=start-end" or
// suffix "bytes=-N" range. bounded=false for open-ended ranges
// (unknown span) and anything unparseable/multi-range.
func rangeSpan(header string) (span int64, bounded bool) {
	rest, ok := strings.CutPrefix(header, "bytes=")
	if !ok || strings.Contains(rest, ",") {
		return 0, false
	}
	startRaw, endRaw, found := strings.Cut(rest, "-")
	if !found {
		return 0, false
	}
	startRaw, endRaw = strings.TrimSpace(startRaw), strings.TrimSpace(endRaw)
	if endRaw == "" {
		// Open-ended: "bytes=0-" is the whole file, "bytes=N-" is
		// everything from N — neither has a span bound.
		return 0, false
	}
	end, err := strconv.ParseInt(endRaw, 10, 64)
	if err != nil || end < 0 {
		return 0, false
	}
	if startRaw == "" {
		// Suffix range: last N bytes.
		if end == 0 {
			return 0, false
		}
		return end, true
	}
	start, err := strconv.ParseInt(startRaw, 10, 64)
	if err != nil || start < 0 || end < start {
		return 0, false
	}
	// end-start+1 overflows for start=0, end=MaxInt64; saturate.
	if end == math.MaxInt64 && start == 0 {
		return math.MaxInt64, true
	}
	return end - start + 1, true
}

// limiterNeutralKey carries the neutral-outcome flag through the
// request context (see MarkLimiterNeutral).
type limiterNeutralKey struct{}

type limiterNeutralFlag struct{ neutral bool }

// MarkLimiterNeutral marks the current request's outcome as neutral
// for the wrapping Limiter: the reserved slot is released instead of
// counted. Step-up prompts (403 step_up_required) and the login
// totp_required prompt use it — a prompt the UI answers by resubmitting
// must not burn the admin's rate budget, in failuresOnly buckets or
// count-every-call buckets alike. No-op outside a Limiter.
func MarkLimiterNeutral(r *http.Request) {
	if flag, ok := r.Context().Value(limiterNeutralKey{}).(*limiterNeutralFlag); ok {
		flag.neutral = true
	}
}

func (l *Limiter) wrap(next http.Handler, cost func(*http.Request) int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Bucket key from Wrap's stamp (derived once per
		// request), shared by reserve and release below.
		key := bucketKeyFor(r)
		weight := 1
		if cost != nil {
			weight = cost(r)
			if weight < 1 {
				weight = 1
			}
		}
		// Reserve a slot atomically before running the handler so
		// parallel attempts cannot all slip past the limit. The
		// reservation is released afterwards for neutral outcomes
		// (MarkLimiterNeutral: step_up_required / totp_required
		// prompts) and, in failuresOnly buckets, for successes;
		// otherwise it stays as a recorded hit/failure. Prior
		// failures are never erased.
		slot, ok := l.reserveWeightedBucket(key, weight)
		if !ok {
			l.writeBlocked(w)
			return
		}
		flag := &limiterNeutralFlag{}
		r = r.WithContext(context.WithValue(r.Context(), limiterNeutralKey{}, flag))
		if !l.failuresOnly {
			// Count-every-call buckets never read the status:
			// skip the recorder allocation and let the handler
			// see the writer as-is (io.Copy sendfile path and
			// Flush/Hijack type assertions included). Only a
			// neutral outcome releases the slot.
			next.ServeHTTP(w, r)
			if flag.neutral {
				l.releaseBucket(key, slot)
			}
			return
		}
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(rec, r)
		if flag.neutral || rec.code < 400 {
			l.releaseBucket(key, slot)
		}
	})
}

func (l *Limiter) writeBlocked(w http.ResponseWriter) {
	// Retry-After is an upper bound (the full window); the oldest hit
	// usually expires sooner. It still lets clients back off sanely.
	retry := int(l.window.Seconds())
	if retry < 1 {
		retry = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]string{"detail": l.message})
}

// allow records a hit of the given weight when the window total stays
// within max. A rejected hit is not recorded, so it cannot permanently
// block later requests.
func (l *Limiter) allow(key string, weight int) bool {
	return l.allowBucket(clientBucketKey(key), weight)
}

// allowBucket is allow with the bucket key already derived
// (bucketKeyFor); the string-keyed wrappers above/below exist
// for callers holding a raw IP.
func (l *Limiter) allowBucket(key string, weight int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.gcLocked(now)
	bucket := l.hits[key]
	if bucket != nil {
		bucket.prune(now, l.window)
		if bucket.weight+weight > l.max {
			l.storePrunedLocked(key, bucket)
			return false
		}
	} else if weight > l.max {
		return false
	}
	if !l.admitLocked(key, now) {
		return false
	}
	if bucket == nil {
		bucket = &limiterBucket{}
	}
	bucket.hits = append(bucket.hits, limiterHit{at: now, weight: weight})
	bucket.weight += weight
	l.storeLocked(key, bucket)
	return true
}

// bucketCap is the effective bucket-map cap.
func (l *Limiter) bucketCap() int {
	if l.maxBuckets > 0 {
		return l.maxBuckets
	}
	return defaultMaxLimiterBuckets
}

// admitLocked reports whether a hit for key may be stored: an
// existing bucket always may; a new bucket only below the cap.
// At the cap, expired buckets are evicted first (the scan stops as
// soon as a slot frees) and the new client is admitted into the
// reclaimed space; denial happens only when every bucket is still
// live. Live buckets are never evicted to make room: that would let
// a flood flush the attacker's own recorded failures. Denial stores
// nothing, so a flood of distinct IPs cannot grow the map (or the GC
// queue) past the cap.
func (l *Limiter) admitLocked(key string, now time.Time) bool {
	if _, ok := l.hits[key]; ok {
		return true
	}
	if len(l.hits) < l.bucketCap() {
		return true
	}
	if l.lastScanFreed == 0 && now.Sub(l.lastFullScan) < limiterFullScanInterval {
		// The last scan found every bucket live moments ago;
		// rescanning per request would hand a new-IP flood an
		// O(buckets) mutex hold for nothing.
		return false
	}
	l.lastFullScan = now
	freed := 0
	for k, bucket := range l.hits {
		bucket.prune(now, l.window)
		if len(bucket.hits) == 0 {
			delete(l.hits, k)
			freed++
			if len(l.hits) < l.bucketCap() {
				break
			}
		}
	}
	l.lastScanFreed = freed
	return len(l.hits) < l.bucketCap()
}

// storePrunedLocked writes back a pruned bucket, deleting it
// outright when nothing live remains instead of leaving an empty
// bucket occupying cap space until GC reaches it.
func (l *Limiter) storePrunedLocked(key string, bucket *limiterBucket) {
	if len(bucket.hits) == 0 {
		delete(l.hits, key)
		return
	}
	l.storeLocked(key, bucket)
}

// storeLocked writes a bucket, enqueueing the key for amortized GC
// unless it already has a queue entry (see inQueue).
func (l *Limiter) storeLocked(key string, bucket *limiterBucket) {
	l.enqueueLocked(key)
	l.hits[key] = bucket
}

// enqueueLocked adds key to the GC queue at most once at a time.
func (l *Limiter) enqueueLocked(key string) {
	if l.inQueue == nil {
		l.inQueue = map[string]bool{}
	}
	if !l.inQueue[key] {
		l.inQueue[key] = true
		l.gcQueue = append(l.gcQueue, key)
	}
}

// reserve atomically prunes the window and, if below the limit, appends a
// provisional hit. The returned slot identifies the hit so release
// can remove exactly it. Reserving up front bounds concurrent attempts:
// in-flight requests already occupy window slots.
func (l *Limiter) reserve(key string) (limiterSlot, bool) {
	return l.reserveWeighted(key, 1)
}

func (l *Limiter) reserveWeighted(key string, weight int) (limiterSlot, bool) {
	return l.reserveWeightedBucket(clientBucketKey(key), weight)
}

func (l *Limiter) reserveWeightedBucket(key string, weight int) (limiterSlot, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.gcLocked(now)
	bucket := l.hits[key]
	if bucket != nil {
		bucket.prune(now, l.window)
		if bucket.weight+weight > l.max {
			l.storePrunedLocked(key, bucket)
			return limiterSlot{}, false
		}
	} else if weight > l.max {
		return limiterSlot{}, false
	}
	if !l.admitLocked(key, now) {
		return limiterSlot{}, false
	}
	if bucket == nil {
		bucket = &limiterBucket{}
	}
	bucket.hits = append(bucket.hits, limiterHit{at: now, weight: weight})
	bucket.weight += weight
	l.storeLocked(key, bucket)
	return limiterSlot{at: now, weight: weight}, true
}

// release removes one reserved slot (successful or neutral outcome). Prior
// failures stay recorded. The scan runs from the newest hit back:
// a released slot is almost always the most recent reservation, so
// the common case is O(1) instead of a full-window scan.
func (l *Limiter) release(key string, slot limiterSlot) {
	l.releaseBucket(clientBucketKey(key), slot)
}

func (l *Limiter) releaseBucket(key string, slot limiterSlot) {
	l.mu.Lock()
	defer l.mu.Unlock()
	bucket := l.hits[key]
	if bucket == nil {
		return
	}
	for i := len(bucket.hits) - 1; i >= 0; i-- {
		h := bucket.hits[i]
		if h.weight == slot.weight && h.at.Equal(slot.at) {
			bucket.hits = append(bucket.hits[:i], bucket.hits[i+1:]...)
			bucket.weight -= h.weight
			// An emptied bucket is deleted at once, freeing cap
			// space; its stale GC-queue entry is skipped there.
			if len(bucket.hits) == 0 {
				delete(l.hits, key)
			}
			return
		}
	}
}

// gcLocked prunes at most gcBudgetPerCall queued buckets: expired buckets
// are deleted, live ones are requeued at the back. Work per call is
// bounded regardless of bucket count (amortized GC); stale buckets are
// reclaimed within ceil(buckets/budget) subsequent calls.
func (l *Limiter) gcLocked(now time.Time) {
	for budget := gcBudgetPerCall; budget > 0 && l.gcHead < len(l.gcQueue); budget-- {
		key := l.gcQueue[l.gcHead]
		l.gcHead++
		delete(l.inQueue, key)
		bucket, ok := l.hits[key]
		if !ok {
			continue
		}
		bucket.prune(now, l.window)
		if len(bucket.hits) == 0 {
			delete(l.hits, key)
			continue
		}
		l.enqueueLocked(key)
	}
	// Compact the consumed queue prefix so it cannot grow unboundedly.
	if l.gcHead > 1024 && l.gcHead*2 >= len(l.gcQueue) {
		l.gcQueue = append([]string(nil), l.gcQueue[l.gcHead:]...)
		l.gcHead = 0
	}
}

// statusRecorder captures the response status for failuresOnly
// limiters. Only the FIRST final status counts — the one net/http
// actually sends: a superfluous second WriteHeader(200) after a
// 404 previously overwrote the recorded code and released the
// flood slot for an error response. Informational 1xx responses
// pass through without deciding the outcome. Flush/ReadFrom apply
// the implicit-200 decision before delegating (io.Copy keeps its
// sendfile path); Hijack/Push delegate down the Unwrap chain, and
// Unwrap lets http.ResponseController reach deadlines.
type statusRecorder struct {
	http.ResponseWriter
	code  int
	wrote bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		s.ResponseWriter.WriteHeader(code)
		return
	}
	if !s.wrote {
		s.wrote = true
		s.code = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	if !s.wrote {
		s.WriteHeader(http.StatusOK)
	}
	return s.ResponseWriter.Write(p)
}

func (s *statusRecorder) ReadFrom(src io.Reader) (int64, error) {
	if !s.wrote {
		s.WriteHeader(http.StatusOK)
	}
	return readFromDelegate(s.ResponseWriter, src)
}

func (s *statusRecorder) Flush() {
	if !s.wrote {
		s.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(s.ResponseWriter).Flush()
}

func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(s.ResponseWriter).Hijack()
}

func (s *statusRecorder) Push(target string, opts *http.PushOptions) error {
	for rw := s.ResponseWriter; rw != nil; {
		if pusher, ok := rw.(http.Pusher); ok {
			return pusher.Push(target, opts)
		}
		uw, ok := rw.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		rw = uw.Unwrap()
	}
	return http.ErrNotSupported
}

func (s *statusRecorder) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

// Semaphore bounds how many requests run a handler concurrently (uploads
// stage to local disk and then stream to Drive, so unbounded parallelism
// is a disk/bandwidth exhaustion vector even for the single admin session
// if it is ever shared or scripted). Excess requests fail fast with 429
// instead of queueing unboundedly; the panel's upload queue is sequential
// and simply retries on the next item.
type Semaphore struct {
	slots   chan struct{}
	message string
}

// NewSemaphore builds a concurrency semaphore allowing n in-flight requests.
func NewSemaphore(n int, message string) *Semaphore {
	if n < 1 {
		n = 1
	}
	return &Semaphore{slots: make(chan struct{}, n), message: message}
}

// semaphoreReleaseKey carries the slot-release function through the
// request context (see ReleaseSemaphore).
type semaphoreReleaseKey struct{}

// ReleaseSemaphore returns the caller's concurrency slot early. The
// upload handler calls it once the response is written and only the
// bounded body drain remains: draining a rejected upload must not
// hold an upload slot (and starve real uploads) for the whole drain.
// Idempotent and a no-op outside a Semaphore.
func ReleaseSemaphore(r *http.Request) {
	if release, ok := r.Context().Value(semaphoreReleaseKey{}).(func()); ok && release != nil {
		release()
	}
}

// Wrap acquires a slot for the duration of the handler, or rejects with
// 429 + Retry-After when all slots are busy. The handler may return
// the slot early with ReleaseSemaphore; the deferred release here is
// then a no-op.
func (s *Semaphore) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case s.slots <- struct{}{}:
			var once sync.Once
			release := func() { once.Do(func() { <-s.slots }) }
			defer release()
			r = r.WithContext(context.WithValue(r.Context(), semaphoreReleaseKey{}, release))
			next.ServeHTTP(w, r)
		default:
			w.Header().Set("Retry-After", "5")
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]string{"detail": s.message})
		}
	})
}
