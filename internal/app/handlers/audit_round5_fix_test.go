package handlers

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round-5 perf: text static assets are gzip-encoded at the
// origin (precompressed cache, distinct ETag), plain otherwise.
func TestServeStaticFileGzip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.js")
	body := strings.Repeat("console.log('drivestash');\n", 4000)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", "/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public, max-age=3600")
	res := rec.Result()
	if res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", res.Header.Get("Content-Encoding"))
	}
	if !strings.Contains(res.Header.Get("ETag"), "-gzip") {
		t.Fatalf("ETag = %q, want -gzip variant", res.Header.Get("ETag"))
	}
	zr, err := gzip.NewReader(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil || string(plain) != body {
		t.Fatalf("gunzipped body mismatch: err=%v len=%d", err, len(plain))
	}
	if rec.Body.Len() >= len(body) {
		t.Fatalf("gzipped size %d not smaller than raw %d", rec.Body.Len(), len(body))
	}

	// No Accept-Encoding: plain body, plain ETag.
	req = httptest.NewRequest("GET", "/app.js", nil)
	rec = httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public, max-age=3600")
	if rec.Result().Header.Get("Content-Encoding") != "" {
		t.Fatal("plain request got Content-Encoding")
	}
	if rec.Body.String() != body {
		t.Fatal("plain body mismatch")
	}
}

// Round-5 perf: AuditTrail tail-reads instead of scanning both
// generations; the newest 100 across rotation still come back
// newest-first.
func TestAuditTrailTailAcrossRotation(t *testing.T) {
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path string, from, to int) {
		var sb strings.Builder
		for i := from; i < to; i++ {
			line, _ := json.Marshal(auditEntry{
				Time:   "2026-12-18T00:00:00Z",
				Event:  "test",
				Detail: fmt.Sprintf("entry-%04d-%s", i, strings.Repeat("x", 200)),
			})
			sb.Write(line)
			sb.WriteByte('\n')
		}
		if err := os.WriteFile(path, []byte(sb.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(auditPath(cfg)+".1", 0, 300)
	write(auditPath(cfg), 300, 360)

	req := httptest.NewRequest("GET", "/api/admin/audit", nil)
	rec := httptest.NewRecorder()
	AuditTrail(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Entries []auditEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Entries) != 100 {
		t.Fatalf("entries = %d, want 100", len(resp.Entries))
	}
	if !strings.HasPrefix(resp.Entries[0].Detail, "entry-0359-") {
		t.Fatalf("newest = %q, want entry-0359", resp.Entries[0].Detail)
	}
	if !strings.HasPrefix(resp.Entries[99].Detail, "entry-0260-") {
		t.Fatalf("oldest in window = %q, want entry-0260", resp.Entries[99].Detail)
	}
}
