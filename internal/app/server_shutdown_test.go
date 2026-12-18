package app

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// M1: graceful shutdown must wait for in-flight requests to drain
// instead of exiting as soon as the listener closes.
func TestServeGracefullyDrainsInFlight(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "done")
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- serveGracefully(server, listener, ctx, 5*time.Second) }()

	type result struct {
		body string
		err  error
	}
	respCh := make(chan result, 1)
	go func() {
		resp, err := http.Get("http://" + listener.Addr().String() + "/")
		if err != nil {
			respCh <- result{err: err}
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		respCh <- result{body: string(body), err: err}
	}()

	<-started
	cancel()

	// Shutdown must not return while the handler is still running.
	select {
	case err := <-serveDone:
		t.Fatalf("serveGracefully returned %v before in-flight request drained", err)
	case <-time.After(200 * time.Millisecond):
	}

	close(release)
	select {
	case res := <-respCh:
		if res.err != nil || res.body != "done" {
			t.Fatalf("in-flight response = %q, err %v; want done", res.body, res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight request never completed")
	}
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("serveGracefully = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveGracefully never returned after drain")
	}
}

// Round-2: a drain that times out must report failure (nonzero
// exit via main's log.Fatalf), not claim a clean stop.
func TestServeGracefullyDrainTimeoutErrors(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- serveGracefully(server, listener, ctx, 100*time.Millisecond) }()
	go func() {
		resp, err := http.Get("http://" + listener.Addr().String() + "/")
		if err == nil {
			resp.Body.Close()
		}
	}()
	<-started
	cancel()
	select {
	case err := <-serveDone:
		if err == nil {
			t.Fatal("serveGracefully = nil after drain timeout, want error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveGracefully never returned after drain timeout")
	}
}
