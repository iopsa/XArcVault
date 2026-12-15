package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// step_up_required prompts (marked neutral) must not count against
// route limiters — failuresOnly or count-every-call alike — while
// unmarked failures still do.
func TestLimiterNeutralPromptsNotCounted(t *testing.T) {
	for _, failuresOnly := range []bool{true, false} {
		limiter := NewLimiter(3, 15*time.Minute, "blocked", failuresOnly)
		prompt := limiter.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			MarkLimiterNeutral(r)
			w.WriteHeader(http.StatusForbidden)
		}))
		for i := 0; i < 10; i++ {
			rec := httptest.NewRecorder()
			prompt.ServeHTTP(rec, httptest.NewRequest("POST", "/api/admin/settings", nil))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("failuresOnly=%v prompt %d: got %d, want 403 (not 429)", failuresOnly, i, rec.Code)
			}
		}
		// Unmarked failures still exhaust the bucket.
		fail := limiter.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}))
		blocked := false
		for i := 0; i < 6; i++ {
			rec := httptest.NewRecorder()
			fail.ServeHTTP(rec, httptest.NewRequest("POST", "/api/admin/settings", nil))
			if rec.Code == http.StatusTooManyRequests {
				blocked = true
				break
			}
		}
		if !blocked {
			t.Fatalf("failuresOnly=%v: unmarked failures never blocked", failuresOnly)
		}
	}
}
