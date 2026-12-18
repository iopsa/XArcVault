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

// Round-4 M2: signals are counted from ONE channel — the first
// cancels (drain), only the second force-exits, and a signal
// after a clean drain (done set) does not. The old
// NotifyContext+sigCh pair could consume the first signal as
// the second under fan-out interleaving.
func TestWatchSignals(t *testing.T) {
	sigCh := make(chan os.Signal, 2)
	ctx, cancel := context.WithCancel(context.Background())
	var done atomic.Bool
	exited := make(chan struct{}, 1)
	go watchSignals(sigCh, cancel, &done, func() { exited <- struct{}{} })
	sigCh <- syscall.SIGTERM
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("first signal did not cancel ctx")
	}
	select {
	case <-exited:
		t.Fatal("first signal force-exited")
	case <-time.After(100 * time.Millisecond):
	}
	sigCh <- syscall.SIGTERM
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("second signal did not force exit")
	}

	// Both buffered before the watcher runs: still first=cancel,
	// second=exit, in order.
	sigCh2 := make(chan os.Signal, 2)
	ctx2, cancel2 := context.WithCancel(context.Background())
	var done2 atomic.Bool
	exited2 := make(chan struct{}, 1)
	sigCh2 <- syscall.SIGINT
	sigCh2 <- syscall.SIGINT
	go watchSignals(sigCh2, cancel2, &done2, func() { exited2 <- struct{}{} })
	select {
	case <-exited2:
	case <-time.After(2 * time.Second):
		t.Fatal("buffered second signal did not force exit")
	}
	if ctx2.Err() == nil {
		t.Fatal("buffered first signal did not cancel ctx")
	}

	// Clean drain finished: late second signal does not exit.
	sigCh3 := make(chan os.Signal, 2)
	_, cancel3 := context.WithCancel(context.Background())
	var done3 atomic.Bool
	done3.Store(true)
	exited3 := make(chan struct{}, 1)
	go watchSignals(sigCh3, cancel3, &done3, func() { exited3 <- struct{}{} })
	sigCh3 <- syscall.SIGTERM
	sigCh3 <- syscall.SIGTERM
	select {
	case <-exited3:
		t.Fatal("late signal force-exited after clean drain")
	case <-time.After(200 * time.Millisecond):
	}
}
