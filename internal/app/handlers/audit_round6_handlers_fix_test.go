package handlers

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/drive"
)

// Round 6: ListFiles retries a dirty empty pool (like
// Download/Upload) instead of answering "no account" forever
// after a failed reload.
func TestListFilesDirtyRetryReloads(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	tokensPath := filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json")
	if err := os.WriteFile(tokensPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pool.Load(context.Background()); err == nil {
		t.Fatal("load of corrupt store succeeded")
	}
	if !pool.ReloadDirty() || pool.Size() != 0 {
		t.Fatalf("dirty=%v size=%d, want dirty empty pool", pool.ReloadDirty(), pool.Size())
	}
	// Operator fixes the store (still no accounts): the listing
	// itself must retry the reload and clear the dirty flag.
	if err := os.WriteFile(tokensPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ListFiles(cfg, pool).ServeHTTP(rec, httptest.NewRequest("GET", "/api/files", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if pool.ReloadDirty() {
		t.Fatal("pool still dirty after ListFiles: dirty retry did not run")
	}
	if !strings.Contains(rec.Body.String(), "No Google Drive account is connected yet") {
		t.Fatalf("body = %s, want no-account message", rec.Body.String())
	}
}

// Round 6: large ListFiles JSON is gzip-encoded when accepted,
// plain (with Vary) otherwise or when small.
func TestWriteFilesJSONGzip(t *testing.T) {
	items := make([]fileItem, 200)
	for i := range items {
		items[i] = fileItem{ID: fmt.Sprintf("id-%04d", i), Name: fmt.Sprintf("file-%04d.txt", i), MimeType: "text/plain"}
	}
	payload := filesListResponse{CurrentFolder: "abc", IsRoot: true, Files: items}

	req := httptest.NewRequest("GET", "/api/files", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	writeFilesJSON(rec, req, payload)
	res := rec.Result()
	if res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", res.Header.Get("Content-Encoding"))
	}
	if res.Header.Get("Vary") != "Accept-Encoding" {
		t.Fatalf("Vary = %q", res.Header.Get("Vary"))
	}
	zr, err := gzip.NewReader(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var decoded filesListResponse
	if err := json.Unmarshal(plain, &decoded); err != nil || len(decoded.Files) != 200 {
		t.Fatalf("decoded files=%d err=%v", len(decoded.Files), err)
	}
	if rec.Body.Len() >= len(plain) {
		t.Fatalf("gzipped %d not smaller than plain %d", rec.Body.Len(), len(plain))
	}

	// q=0 refuses gzip even for a large payload.
	req = httptest.NewRequest("GET", "/api/files", nil)
	req.Header.Set("Accept-Encoding", "gzip;q=0")
	rec = httptest.NewRecorder()
	writeFilesJSON(rec, req, payload)
	if rec.Result().Header.Get("Content-Encoding") != "" {
		t.Fatal("gzip;q=0 still got gzip")
	}
	if rec.Result().Header.Get("Vary") != "Accept-Encoding" {
		t.Fatal("plain variant missing Vary")
	}

	// Small payload stays plain.
	req = httptest.NewRequest("GET", "/api/files", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec = httptest.NewRecorder()
	writeFilesJSON(rec, req, filesListResponse{CurrentFolder: "abc", Files: []fileItem{}})
	if rec.Result().Header.Get("Content-Encoding") != "" {
		t.Fatal("small payload gzipped")
	}
}

// Round 6: Accept-Encoding parsing (q-values, case, wildcard).
func TestAcceptsGzip(t *testing.T) {
	cases := map[string]bool{
		"":                       false,
		"gzip":                   true,
		"GZIP":                   true,
		"GZip ; Q=0.5":           true,
		"gzip;q=0":               false,
		"gzip;q=0.0":             false,
		"gzip;q=0.000":           false,
		"gzip;q=0.001":           true,
		"br":                     false,
		"br, gzip":               true,
		"*":                      true,
		"*;q=0.5":                true,
		"*;q=0":                  false,
		"gzip;q=0, *;q=1":        false,
		"*;q=0, gzip":            true,
		"x-gzip":                 true,
		"gzip;q=abc":             false,
		"gzip;q=2":               false,
		"identity;q=0, *;q=0.25": true,
		"gzip;q=0, x-gzip;q=0.5": false, // first explicit token wins
	}
	for header, want := range cases {
		req := httptest.NewRequest("GET", "/", nil)
		if header != "" {
			req.Header.Set("Accept-Encoding", header)
		}
		if got := acceptsGzip(req); got != want {
			t.Errorf("acceptsGzip(%q) = %v, want %v", header, got, want)
		}
	}
}

// Round 6: numeric ?v= assets are immutable-cached; anything
// else keeps the revalidating lifetime.
func TestAssetCacheControl(t *testing.T) {
	cases := map[string]string{
		"/app.js?v=33":          "private, max-age=31536000, immutable",
		"/style.css?v=25":       "private, max-age=31536000, immutable",
		"/app.js":               "public, max-age=3600, must-revalidate",
		"/app.js?v=":            "public, max-age=3600, must-revalidate",
		"/app.js?v=abc":         "public, max-age=3600, must-revalidate",
		"/app.js?v=33x":         "public, max-age=3600, must-revalidate",
		"/app.js?v=12345678901": "public, max-age=3600, must-revalidate",
	}
	for target, want := range cases {
		if got := assetCacheControl(httptest.NewRequest("GET", target, nil)); got != want {
			t.Errorf("assetCacheControl(%q) = %q, want %q", target, got, want)
		}
	}
}

// Round 6: DeleteAccount surfaces a degraded pool reload in the
// response instead of only logging it.
func TestDeleteAccountDegradedWarning(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	orig := revokeOAuthTokenFn
	revokeOAuthTokenFn = func(refresh, access string) {}
	t.Cleanup(func() { revokeOAuthTokenFn = orig })
	if err := pool.MutateTokens(func(data map[string]drive.TokenRecord) error {
		data["a@example.com"] = drive.TokenRecord{RefreshToken: "r"}
		// A degenerate record for another account (no refresh
		// or access token) makes the post-delete reload
		// degraded: the snapshot swaps, that account fails
		// to build a client.
		data["b@example.com"] = drive.TokenRecord{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("DELETE", "/api/storage/accounts/x", nil)
	req.SetPathValue("email", "a@example.com")
	req.Header.Set("X-Step-Up-Password-B64", base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
	rec := httptest.NewRecorder()
	DeleteAccount(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		PoolReloadDegraded bool   `json:"pool_reload_degraded"`
		Warning            string `json:"warning"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.PoolReloadDegraded || resp.Warning == "" {
		t.Fatalf("resp = %s, want pool_reload_degraded + warning", rec.Body.String())
	}
	if _, ok := pool.ReadTokens()["a@example.com"]; ok {
		t.Fatal("deleted account still in store")
	}
}

// Round 6 perf: download progress/deadline updates are coalesced
// (not one per 16KiB chunk), data intact, idle stall still fires.
func TestCopyIdleProgressCoalescedProgress(t *testing.T) {
	const total = 4 << 20
	src := &chunkReader{remaining: total, chunk: 16 << 10}
	progress := 0
	n, err := copyIdleProgress(io.Discard, src, time.Minute, func() { progress++ })
	if err != nil || n != total {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if progress > 3 {
		t.Fatalf("onProgress called %d times for %d chunks, want coalesced", progress, total/(16<<10))
	}

	// One chunk, then a stall: idle timeout with the chunk kept.
	pr, pw := io.Pipe()
	defer pr.Close()
	go func() {
		_, _ = pw.Write([]byte("chunk"))
	}()
	var buf strings.Builder
	if _, err := copyIdleProgress(&buf, pr, 80*time.Millisecond, nil); !errors.Is(err, errIdleTimeout) {
		t.Fatalf("stall err = %v, want errIdleTimeout", err)
	}
	if buf.String() != "chunk" {
		t.Fatalf("buf = %q, want chunk", buf.String())
	}
	_ = pw.Close()
}

// Round 6 perf: staging onProgress (read-deadline reset +
// reservation Touch in Upload) is throttled, not per chunk.
func TestCopyStagingProgressThrottled(t *testing.T) {
	src := &chunkReader{remaining: 1 << 20, chunk: 4 << 10}
	progress := 0
	n, err := copyStaging(io.Discard, src, 0, nil, func() { progress++ })
	if err != nil || n != 1<<20 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if progress > 2 {
		t.Fatalf("onProgress called %d times, want throttled", progress)
	}
}

// Round 6: passphrase length cap on export, import, weak check
// and envelope seal/open — before weak scans / argon2.
func TestBackupPassphraseTooLongCap(t *testing.T) {
	long := strings.Repeat("x", maxBackupPassphraseRunes+1)
	if !backupPassphraseTooLong(long) {
		t.Fatal("1025 runes not too long")
	}
	if backupPassphraseTooLong(strings.Repeat("x", maxBackupPassphraseRunes)) {
		t.Fatal("1024 runes flagged too long")
	}
	if !backupPassphraseWeak(long) {
		t.Fatal("over-cap passphrase not weak")
	}
	if _, err := encryptBackupEnvelope([]byte("{}"), long); err == nil {
		t.Fatal("encrypt accepted over-cap passphrase")
	}
	if _, err := decryptBackupEnvelope([]byte("{}"), long); err == nil {
		t.Fatal("decrypt accepted over-cap passphrase")
	}

	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	header := base64.StdEncoding.EncodeToString([]byte(long))

	req := httptest.NewRequest("GET", "/api/admin/backup", nil)
	req.Header.Set(backupPassphraseHeader, header)
	rec := httptest.NewRecorder()
	ExportBackup(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "backup_passphrase_too_long") {
		t.Fatalf("export over-cap: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest("POST", "/api/admin/backup/import",
		strings.NewReader(`{"format":"drivestash-backup-encrypted"}`))
	req.Header.Set(backupPassphraseHeader, header)
	rec = httptest.NewRecorder()
	ImportBackup(cfg, pool).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "backup_passphrase_too_long") {
		t.Fatalf("import over-cap: %d %s", rec.Code, rec.Body.String())
	}
}

// Round 6 perf: audit tail starting from a 64KiB window still
// quadruples correctly when entries are large.
func TestAuditTrailTailLargeEntries(t *testing.T) {
	cfg := strongTestConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for i := 0; i < 200; i++ {
		line, _ := json.Marshal(auditEntry{
			Time:   "2026-12-18T00:00:00Z",
			Event:  "test",
			Detail: fmt.Sprintf("entry-%04d-%s", i, strings.Repeat("x", 1000)),
		})
		sb.Write(line)
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(auditPath(cfg), []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	AuditTrail(cfg).ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/audit", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Entries []auditEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Entries) != 100 ||
		!strings.HasPrefix(resp.Entries[0].Detail, "entry-0199-") ||
		!strings.HasPrefix(resp.Entries[99].Detail, "entry-0100-") {
		t.Fatalf("entries=%d first/last mismatch", len(resp.Entries))
	}
}
