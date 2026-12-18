package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Round-3 Low: flood exemption is method-checked.
func TestFloodExemptMethodChecked(t *testing.T) {
	cases := []struct {
		method, path string
		want         bool
	}{
		{"GET", "/", true},
		{"HEAD", "/app.js", true},
		{"POST", "/app.js", false},
		{"DELETE", "/api/health", false},
		{"GET", "/api/health", true},
		{"POST", "/api/auth/login", true},
		{"GET", "/api/auth/login", false},
		{"GET", "/api/files", false},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if got := floodExempt(req); got != tc.want {
			t.Errorf("floodExempt(%s %s) = %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
	_ = http.MethodGet
}

// Round-3 Low: second signal force-exits even when both signals
// were buffered before the watcher ran; a signal after a clean
// drain (done set) does not.
func TestWatchSecondSignal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 2)
	var done atomic.Bool
	exited := make(chan struct{}, 1)
	go watchSecondSignal(ctx, sigCh, &done, func() { exited <- struct{}{} })
	// Both signals land before cancellation is observed.
	sigCh <- syscall.SIGTERM
	sigCh <- syscall.SIGTERM
	cancel()
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("second signal did not force exit")
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	sigCh2 := make(chan os.Signal, 2)
	var done2 atomic.Bool
	done2.Store(true)
	exited2 := make(chan struct{}, 1)
	go watchSecondSignal(ctx2, sigCh2, &done2, func() { exited2 <- struct{}{} })
	sigCh2 <- syscall.SIGINT
	sigCh2 <- syscall.SIGINT
	cancel2()
	select {
	case <-exited2:
		t.Fatal("late signal force-exited after clean drain")
	case <-time.After(200 * time.Millisecond):
	}
}
