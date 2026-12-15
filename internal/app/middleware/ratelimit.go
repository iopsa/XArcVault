package middleware

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Limiter is a per-IP sliding window limiter approximating
// express-rate-limit (5/15min login with skipSuccessfulRequests,
// 120/min read, 60/min download).
type Limiter struct {
	max          int
	window       time.Duration
	message      string
	failuresOnly bool
	mu           sync.Mutex
	hits         map[string][]time.Time
	lastGCTime   time.Time
}

// NewLimiter builds a limiter. failuresOnly mirrors skipSuccessfulRequests.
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
				writeBlocked(w, l.message)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		// failuresOnly (login): reserve a slot atomically before running
		// the handler so parallel attempts cannot all slip past the limit.
		// The reservation becomes a recorded failure unless the handler
		// reports success or a neutral outcome (e.g. totp_required, which
		// must neither count as a failure nor erase earlier failures).
		slot, ok := l.reserve(ip)
		if !ok {
			writeBlocked(w, l.message)
			return
		}
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(rec, r)
		if rec.code < 400 {
			l.release(ip, slot)
		}
	})
}

func writeBlocked(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]string{"detail": message})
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

// allowAsTest is reserved for future use.
type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.code = code
	s.ResponseWriter.WriteHeader(code)
}

// ClientIP mirrors express 'trust proxy: loopback': when the direct peer is a
// loopback address (nginx) and X-Forwarded-For exists, use the rightmost
// entry appended by the trusted hop; otherwise use the remote address.
func ClientIP(r *http.Request) string {
	remote := r.RemoteAddr
	if h, _, err := net.SplitHostPort(remote); err == nil {
		remote = h
	}
	if ip := net.ParseIP(remote); ip != nil && ip.IsLoopback() {
		xff := r.Header.Get("X-Forwarded-For")
		if xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				c := strings.TrimSpace(parts[i])
				if pip := net.ParseIP(c); pip != nil && pip.IsLoopback() {
					continue
				}
				return c
			}
		}
	}
	return remote
}
