package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Download pricing by span / inline-cap applicability: open-ended
// ranges and uncapped inline cost full price; bounded spans price
// proportionally.
func TestDownloadCostBySpan(t *testing.T) {
	cases := []struct {
		name   string
		range_ string
		query  string
		want   int
	}{
		{"full", "", "", 10},
		{"inline uncapped", "", "?inline=1", 10},
		{"open from zero", "bytes=0-", "", 10},
		{"open from offset", "bytes=5000000-", "", 10},
		{"inline open", "bytes=0-", "?inline=1", 10},
		{"small seek", "bytes=0-99", "", 1},
		{"inline bounded seek", "bytes=100-199", "?inline=1", 1},
		{"4MiB span", "bytes=0-4194303", "", 1},
		{"8MiB span", "bytes=0-8388607", "", 2},
		{"40MiB span", "bytes=0-41943039", "", 10},
		{"huge span capped", "bytes=0-999999999", "", 10},
		{"suffix small", "bytes=-500", "", 1},
		{"suffix huge", "bytes=-999999999", "", 10},
		{"multi range", "bytes=0-99,200-299", "", 10},
		{"garbage range", "bananas", "", 10},
		{"reversed range", "bytes=200-100", "", 10},
	}
	for _, tc := range cases {
		req := httptest.NewRequest("GET", "/api/download/file1"+tc.query, nil)
		if tc.range_ != "" {
			req.Header.Set("Range", tc.range_)
		}
		if got := DownloadCost(req); got != tc.want {
			t.Errorf("%s: DownloadCost = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// A handler can return its semaphore slot early (upload drain); the
// next request then acquires it while the first is still running,
// and the deferred release stays a no-op.
func TestSemaphoreEarlyRelease(t *testing.T) {
	sem := NewSemaphore(1, "busy")
	releaseSeen := make(chan struct{})
	proceed := make(chan struct{})
	handler := sem.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ReleaseSemaphore(r)
		ReleaseSemaphore(r) // idempotent
		close(releaseSeen)
		<-proceed
		w.WriteHeader(http.StatusOK)
	}))
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("POST", "/api/upload", nil))
		done <- rec.Code
	}()
	select {
	case <-releaseSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("first handler never released")
	}
	// Slot is free even though the first handler still runs.
	second := sem.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	second.ServeHTTP(rec, httptest.NewRequest("POST", "/api/upload", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("second request after early release: got %d, want 200", rec.Code)
	}
	close(proceed)
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Fatalf("first handler code = %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first handler never finished")
	}
	// ReleaseSemaphore outside a semaphore is a no-op.
	ReleaseSemaphore(httptest.NewRequest("GET", "/", nil))
}
