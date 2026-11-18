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
		// failuresOnly (login): the full window already means blocked even
		// before this request; otherwise run it and count only failures.
		if l.hitCount(ip) >= l.max {
			writeBlocked(w, l.message)
			return
		}
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(rec, r)
		if rec.code >= 400 {
			l.record(ip)
		} else {
			l.success(ip)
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

// hitCount reports the recorded hits in the window without appending.
func (l *Limiter) hitCount(key string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	arr := l.hits[key]
	now := time.Now()
	n := len(arr)
	i := 0
	for i < n && now.Sub(arr[i]) > l.window {
		i++
	}
	return n - i
}

// record appends a hit and returns the hit count inside the window.
func (l *Limiter) record(key string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.gcLocked(now)
	arr := append(l.hits[key], now)
	// prune oldest beyond window
	n := len(arr)
	i := 0
	for i < n && now.Sub(arr[i]) > l.window {
		i++
	}
	arr = arr[i:]
	l.hits[key] = arr
	return len(arr)
}

// success decrements the failure count (skipSuccessfulRequests).
func (l *Limiter) success(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	arr := l.hits[key]
	if len(arr) > 0 {
		l.hits[key] = arr[1:]
	}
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
