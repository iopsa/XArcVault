package middleware

import (
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Round 10 #2 (middleware half): SaturatingAdd never wraps, and
// MaxBody keeps a counting cap for chunked bodies and for
// saturated/negative huge limits instead of silently uncapping.
func TestSaturatingAddAndMaxBodyHuge(t *testing.T) {
	for _, tc := range []struct{ a, b, want int64 }{
		{math.MaxInt64, 1 << 20, math.MaxInt64},
		{math.MaxInt64 - 5, 10, math.MaxInt64},
		{math.MinInt64, -1, math.MinInt64},
		{5, 7, 12},
		{-5, 7, 2},
	} {
		if got := SaturatingAdd(tc.a, tc.b); got != tc.want {
			t.Errorf("SaturatingAdd(%d, %d) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	read := func(limit int64, body string) (string, error) {
		var got []byte
		var rerr error
		handler := MaxBody(limit)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, rerr = io.ReadAll(r.Body)
		}))
		req := httptest.NewRequest("POST", "/api/upload", strings.NewReader(body))
		req.ContentLength = -1 // chunked: no declared length
		handler.ServeHTTP(httptest.NewRecorder(), req)
		return string(got), rerr
	}

	// Chunked cap preserved: bytes are counted as they arrive.
	if _, err := read(4, "0123456789"); err == nil {
		t.Fatal("chunked body over MaxBody(4) read without error")
	} else {
		var maxErr *http.MaxBytesError
		if !errors.As(err, &maxErr) {
			t.Fatalf("chunked over-cap error = %v, want MaxBytesError", err)
		}
	}
	// Huge/saturated/negative limits are effectively unlimited for
	// any real body, not wrapped into rejecting or uncapping.
	for _, limit := range []int64{math.MaxInt64, SaturatingAdd(math.MaxInt64, 1<<20), -1, math.MinInt64} {
		got, err := read(limit, "hello")
		if err != nil || got != "hello" {
			t.Fatalf("MaxBody(%d) chunked read = %q, %v; want hello, nil", limit, got, err)
		}
	}
}
