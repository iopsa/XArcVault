package handlers

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// chunkReader returns data in fixed-size chunks, like TLS records
// (16KiB) feeding the download copy loop.
type chunkReader struct {
	remaining int64
	chunk     int
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := r.chunk
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	if n > len(p) {
		n = len(p)
	}
	r.remaining -= int64(n)
	return n, nil
}

func BenchmarkCopyIdleProgress16KChunks(b *testing.B) {
	const total = 64 << 20
	b.SetBytes(total)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		src := &chunkReader{remaining: total, chunk: 16 << 10}
		n, err := copyIdleProgress(io.Discard, src, time.Minute, nil)
		if err != nil || n != total {
			b.Fatalf("n=%d err=%v", n, err)
		}
	}
}

func BenchmarkCopyStaging4KChunks(b *testing.B) {
	const total = 64 << 20
	dir := b.TempDir()
	b.SetBytes(total)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		f, err := os.Create(filepath.Join(dir, "stage"))
		if err != nil {
			b.Fatal(err)
		}
		src := &chunkReader{remaining: total, chunk: 4 << 10}
		ensure := func(target int64) error { return nil }
		n, err := copyStaging(f, src, 0, ensure, func() {})
		f.Close()
		if err != nil || n != total {
			b.Fatalf("n=%d err=%v", n, err)
		}
	}
}
