package handlers

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// ML6: a gzip token straddling the Accept-Encoding scan cutoff
// must not decide the answer — "gzip" at the budget edge may
// really be "gzip;q=0" past it.
func TestRound8AcceptsGzipTruncatedSegment(t *testing.T) {
	req := func(header string) *http.Request {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Accept-Encoding", header)
		return r
	}
	// 1020 bytes of terminated segments, then "gzip;q=0": the
	// scan budget ends exactly after "gzip".
	straddle := strings.Repeat("a,", 510) + "gzip;q=0"
	if acceptsGzip(req(straddle)) {
		t.Fatal("truncated gzip segment accepted (q=0 past cutoff ignored)")
	}
	// A complete explicit segment before the padding decides.
	if !acceptsGzip(req("gzip," + strings.Repeat("a,", 600))) {
		t.Fatal("complete gzip segment before padding refused")
	}
	if acceptsGzip(req("gzip;q=0," + strings.Repeat("a,", 600))) {
		t.Fatal("complete gzip;q=0 segment before padding accepted")
	}
}

type round8ChunkReader struct {
	chunks int
}

func (r *round8ChunkReader) Read(p []byte) (int, error) {
	if r.chunks == 0 {
		return 0, io.EOF
	}
	r.chunks--
	return copy(p, "data"), nil
}

type round8SlowWriter struct {
	buf   bytes.Buffer
	delay time.Duration
}

func (w *round8SlowWriter) Write(p []byte) (int, error) {
	time.Sleep(w.delay)
	return w.buf.Write(p)
}

// ML1: progress (write-deadline refresh) fires between chunks
// of a coalesced batch, not once per batch, so a slow-but-
// progressing client is not killed mid-batch.
func TestRound8CopyIdleProgressPerChunk(t *testing.T) {
	progress := 0
	dst := &round8SlowWriter{delay: 30 * time.Millisecond}
	n, err := copyIdleProgress(dst, &round8ChunkReader{chunks: 8}, 200*time.Millisecond, func() { progress++ })
	if err != nil {
		t.Fatal(err)
	}
	if n != 32 || dst.buf.Len() != 32 {
		t.Fatalf("copied %d bytes (buf %d), want 32", n, dst.buf.Len())
	}
	if progress < 3 {
		t.Fatalf("progress callbacks = %d, want per-chunk refreshes (>=3)", progress)
	}
}
