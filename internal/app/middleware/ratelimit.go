package middleware

import (
	"encoding/json"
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
// Client identity is ClientIP: the direct peer, or — only when the peer is
// loopback (the trusted reverse proxy) — the rightmost non-loopback
// X-Forwarded-For entry. X-Forwarded-For from any other peer is stripped
// by Wrap before routing and ignored here, so it cannot be spoofed to
// evade limits. Deployments whose proxy does not connect from loopback
// therefore share one bucket per proxy address; see README trust model.
type Limiter struct {
	max          int
	window       time.Duration
	message      string
	failuresOnly bool
	mu           sync.Mutex
	hits         map[string][]time.Time
	lastGCTime   time.Time
}

// NewLimiter builds a limiter. failuresOnly mirrors skipSuccessfulRequests:
// only responses with status >= 400 consume the budget, but slots are
// reserved atomically up front so parallel attempts stay bounded.
func NewLimiter(max int, window time.Duration, message string, failuresOnly bool) *Limiter {
	return &Limiter{
		max:          max,
		window:       window,
		message:      message,
		failuresOnly: failuresOnly,
		hits:         map[string][]time.Time{},
		lastGCTime:   time.Now(),
	}
}

// Wrap enforces the limit around the next handler.
func (l *Limiter) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := ClientIP(r)
		if !l.failuresOnly {
			if !l.allow(ip) {
				l.writeBlocked(w)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		// failuresOnly (login, TOTP proof): reserve a slot atomically
		// before running the handler so parallel attempts cannot all slip
		// past the limit. The reservation becomes a recorded failure
		// unless the handler reports success or a neutral outcome (e.g.
		// totp_required, which must neither count as a failure nor erase
		// earlier failures).
		slot, ok := l.reserve(ip)
		if !ok {
			l.writeBlocked(w)
			return
		}
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(rec, r)
		if rec.code < 400 {
			l.release(ip, slot)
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

func (l *Limiter) allow(key string) bool {
	n := l.record(key)
	if n > l.max {
		// The recording itself must not permanently block later requests:
		// drop the just-appended hit over the limit.
		l.mu.Lock()
		if arr := l.hits[key]; len(arr) > 0 {
			l.hits[key] = arr[:len(arr)-1]
		}
		l.mu.Unlock()
		return false
	}
	return true
}

// record appends a hit and returns the hit count inside the window.
func (l *Limiter) record(key string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.gcLocked(now)
	arr := append(pruneWindow(l.hits[key], now, l.window), now)
	l.hits[key] = arr
	return len(arr)
}

// reserve atomically prunes the window and, if below the limit, appends a
// provisional hit. The returned timestamp identifies the slot so release
// can remove exactly it. Reserving up front bounds concurrent attempts:
// in-flight requests already occupy window slots.
func (l *Limiter) reserve(key string) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.gcLocked(now)
	arr := pruneWindow(l.hits[key], now, l.window)
	if len(arr) >= l.max {
		l.hits[key] = arr
		return time.Time{}, false
	}
	arr = append(arr, now)
	l.hits[key] = arr
	return now, true
}

// release removes one reserved slot (successful or neutral outcome). Prior
// failures stay recorded.
func (l *Limiter) release(key string, slot time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	arr := l.hits[key]
	for i, t := range arr {
		if t.Equal(slot) {
			l.hits[key] = append(arr[:i], arr[i+1:]...)
			return
		}
	}
}

func pruneWindow(arr []time.Time, now time.Time, window time.Duration) []time.Time {
	i := 0
	for i < len(arr) && now.Sub(arr[i]) > window {
		i++
	}
	return arr[i:]
}

func (l *Limiter) gcLocked(now time.Time) {
	if now.Sub(l.lastGCTime) < time.Minute && len(l.hits) < 4096 {
		return
	}
	l.lastGCTime = now
	for k, arr := range l.hits {
		n := len(arr)
		i := 0
		for i < n && now.Sub(arr[i]) > l.window {
			i++
		}
		if i == n {
			delete(l.hits, k)
		} else if i > 0 {
			l.hits[k] = arr[i:]
		}
	}
}

// statusRecorder captures the response status for failuresOnly limiters.
// Unwrap lets http.ResponseController reach Flush/Hijack/deadlines on the
// underlying writer.
type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.code = code
	s.ResponseWriter.WriteHeader(code)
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

// Wrap acquires a slot for the duration of the handler, or rejects with
// 429 + Retry-After when all slots are busy.
func (s *Semaphore) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case s.slots <- struct{}{}:
			defer func() { <-s.slots }()
			next.ServeHTTP(w, r)
		default:
			w.Header().Set("Retry-After", "5")
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]string{"detail": s.message})
		}
	})
}

// ClientIP returns the rate-limit identity for a request. X-Forwarded-For
// is honoured only when the direct peer is loopback (the trusted reverse
// proxy, e.g. nginx on the same host): then the rightmost valid
// non-loopback entry — the one appended by the trusted hop — is the
// client. Entries that do not parse as IPs are skipped, never trusted as
// bucket keys. From any other peer the header is ignored entirely (Wrap
// also strips it), so a remote client cannot spoof its bucket.
func ClientIP(r *http.Request) string {
	remote := r.RemoteAddr
	if h, _, err := net.SplitHostPort(remote); err == nil {
		remote = h
	}
	remote = strings.Trim(remote, "[]")
	if ip := net.ParseIP(remote); ip != nil && ip.IsLoopback() {
		xff := r.Header.Get("X-Forwarded-For")
		if xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				c := strings.TrimSpace(parts[i])
				pip := net.ParseIP(c)
				if pip == nil || pip.IsLoopback() {
					continue
				}
				return pip.String()
			}
		}
	}
	return remote
}
