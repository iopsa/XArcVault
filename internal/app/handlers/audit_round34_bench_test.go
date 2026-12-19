package handlers

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Temporary measurement (round 34 report): raw vs gzip vs
// brotli for current static assets. Read-only.
func TestRound34MeasureAssets(t *testing.T) {
	if os.Getenv("MEASURE_ASSETS") == "" {
		t.Skip("set MEASURE_ASSETS=1")
	}
	names := []string{"index.html", "app.js", "style.css", "theme-init.js",
		"passphrase-check.js", "favicon.svg",
		"fonts/ubuntu-400.woff2", "fonts/ubuntu-500.woff2"}
	for _, name := range names {
		path := filepath.Join("..", "..", "..", "static", name)
		info, err := os.Stat(path)
		if err != nil {
			t.Logf("%s: %v", name, err)
			continue
		}
		start := time.Now()
		gz, gzOK := compressedStaticCtx(t.Context(), path, info, "gzip")
		gzDur := time.Since(start)
		start = time.Now()
		br, brOK := compressedStaticCtx(t.Context(), path, info, "br")
		brDur := time.Since(start)
		t.Logf("%s raw=%d gzip=%d(ok=%v,%v) br=%d(ok=%v,%v)",
			name, info.Size(), len(gz), gzOK, gzDur.Round(time.Millisecond),
			len(br), brOK, brDur.Round(time.Millisecond))
	}
}

func BenchmarkRound34StaticCacheHit(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "app.js")
	data := make([]byte, 0, 350000)
	for len(data) < 350000 {
		data = append(data, []byte("function panel(){return 42;}//x\n")...)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		b.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		b.Fatal(err)
	}
	if _, ok := compressedStaticCtx(b.Context(), path, info, "br"); !ok {
		b.Fatal("warm failed")
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := compressedStaticCtx(b.Context(), path, info, "br"); !ok {
			b.Fatal("cache miss")
		}
	}
}
