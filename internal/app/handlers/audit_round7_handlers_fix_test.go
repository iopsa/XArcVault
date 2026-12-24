package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
)

// deadlineRecorder captures SetWriteDeadline calls (the
// ResponseController interface httptest.Recorder lacks).
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
	calls    int
}

func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error {
	d.deadline = t
	d.calls++
	return nil
}

// Round 7 M9: JSON responses carry a per-write deadline — the
// server has no global WriteTimeout, so a client that stops
// reading must not pin the handler on a tiny error body. The
// listing writer gets its own (longer) deadline.
func TestWriteJSONAndListingWriteDeadlines(t *testing.T) {
	before := time.Now()
	rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	writeJSON(rec, http.StatusOK, map[string]bool{"ok": true})
	if rec.calls != 1 || rec.deadline.Before(before.Add(jsonWriteTimeout-time.Second)) ||
		rec.deadline.After(time.Now().Add(jsonWriteTimeout+time.Second)) {
		t.Fatalf("writeJSON deadline calls=%d deadline=%v, want ~now+%v",
			rec.calls, rec.deadline, jsonWriteTimeout)
	}

	before = time.Now()
	rec = &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	req := httptest.NewRequest("GET", "/api/files", nil)
	writeFilesJSON(rec, req, filesListResponse{CurrentFolder: "abc", Files: []fileItem{}})
	if rec.calls != 1 || rec.deadline.Before(before.Add(59*time.Second)) ||
		rec.deadline.After(time.Now().Add(61*time.Second)) {
		t.Fatalf("writeFilesJSON deadline calls=%d deadline=%v, want ~now+60s",
			rec.calls, rec.deadline)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("writeFilesJSON status %d", rec.Code)
	}
}

// Round 7 M9: the listing total budget bounds the whole
// upstream sequence (ancestry + pagination), not just each
// page. With the budget already spent, ListFiles fails fast
// instead of stacking per-page Drive timeouts.
func TestListFilesTotalBudget(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := pool.MutateTokens(func(data map[string]drive.TokenRecord) error {
		data["a@example.com"] = drive.TokenRecord{RefreshToken: "r"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := pool.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	old := listFilesBudget
	listFilesBudget = time.Nanosecond
	t.Cleanup(func() { listFilesBudget = old })

	start := time.Now()
	rec := httptest.NewRecorder()
	ListFiles(cfg, pool).ServeHTTP(rec, httptest.NewRequest("GET", "/api/files", nil))
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("listing with spent budget took %v", elapsed)
	}
	if rec.Code == http.StatusOK {
		t.Fatalf("listing with spent budget succeeded: %s", rec.Body.String())
	}
}

// Round 7 perf: acceptsGzip returns on the first explicit token
// and never scans past its byte budget, however large the
// (unauthenticated, flood-exempt) header is. A wildcard verdict
// is not trusted when unexamined header remains.
func TestAcceptsGzipEarlyReturnAndHugeHeader(t *testing.T) {
	huge := strings.Repeat("br,", 20000) // 60KB of tokens
	cases := map[string]bool{
		// Explicit token first: decided immediately, the
		// 60KB tail is never scanned.
		"gzip," + huge:         true,
		"gzip;q=0," + huge:     false,
		"x-gzip;q=0.5," + huge: true,
		// Explicit token beyond the scan budget: plain,
		// never a guess.
		huge + "gzip": false,
		// Wildcard with unexamined tail: an explicit
		// refusal could hide past the cutoff.
		"*;q=1," + huge: false,
		// Wildcard fully inside the budget still counts.
		"*;q=1":                   true,
		"br, *;q=0.5":             true,
		"gzip;q=0, *;q=1":         false,
		"*;q=1, gzip;q=0":         false,
		"br;q=1, gzip":            true,
		strings.Repeat("a", 5000): false,
	}
	for header, want := range cases {
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Accept-Encoding", header)
		if got := acceptsGzip(req); got != want {
			t.Errorf("acceptsGzip(%.40q...) = %v, want %v", header, got, want)
		}
	}
	// Repeated headers combine; budget spans all of them.
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Add("Accept-Encoding", strings.Repeat("br,", 1000))
	req.Header.Add("Accept-Encoding", "gzip")
	if acceptsGzip(req) {
		t.Error("gzip in a later header past the budget accepted")
	}
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Add("Accept-Encoding", "br")
	req.Header.Add("Accept-Encoding", "gzip")
	if !acceptsGzip(req) {
		t.Error("gzip in second header not accepted")
	}
}

// Round 7 perf: the static gzip cache is bounded (entries and
// bytes, FIFO) and compresses singleflight per key; a matching
// If-None-Match answers 304 without compressing at all.
func TestGzipCacheBoundedSingleflightAndINM(t *testing.T) {
	c := &gzipCacheT{entries: map[gzipCacheKey][]byte{}, inflight: map[gzipCacheKey]*gzipCall{}}
	for i := 0; i < gzipCacheMaxEntries+10; i++ {
		c.storeLocked(gzipCacheKey{path: fmt.Sprintf("k%d", i)}, make([]byte, 1024))
	}
	if len(c.entries) > gzipCacheMaxEntries {
		t.Fatalf("entries = %d, want <= %d", len(c.entries), gzipCacheMaxEntries)
	}
	if _, ok := c.entries[gzipCacheKey{path: "k0"}]; ok {
		t.Fatal("oldest entry not evicted")
	}
	big := &gzipCacheT{entries: map[gzipCacheKey][]byte{}, inflight: map[gzipCacheKey]*gzipCall{}}
	for i := 0; i < 8; i++ {
		big.storeLocked(gzipCacheKey{path: fmt.Sprintf("b%d", i)}, make([]byte, 512<<10))
	}
	if big.bytes > gzipCacheMaxBytes {
		t.Fatalf("cached bytes = %d, want <= %d", big.bytes, gzipCacheMaxBytes)
	}
	big.storeLocked(gzipCacheKey{path: "huge"}, make([]byte, gzipCacheMaxBytes+1))
	if _, ok := big.entries[gzipCacheKey{path: "huge"}]; ok {
		t.Fatal("oversize entry retained")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "app.js")
	body := strings.Repeat("console.log('drivestash');\n", 4000)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	// If-None-Match with the gzip ETag: 304. Round 37
	// low: on a cold cache the serving variant is
	// undecided, so the asset compresses first and the
	// 304 claims the variant that actually serves --
	// an early 304 could claim a variant that turns
	// out incompressible.
	plainReq := httptest.NewRequest("GET", "/app.js", nil)
	plainRec := httptest.NewRecorder()
	serveStaticFile(plainRec, plainReq, path, "public, max-age=3600")
	etag := strings.TrimSuffix(plainRec.Header().Get("ETag"), `"`) + `-gzip"`
	req := httptest.NewRequest("GET", "/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("If-None-Match", etag)
	rec := httptest.NewRecorder()
	serveStaticFile(rec, req, path, "public, max-age=3600")
	if rec.Code != http.StatusNotModified {
		t.Fatalf("INM status %d, want 304", rec.Code)
	}
	key := gzipCacheKeyFor(path, info)
	gzipCache.mu.Lock()
	_, cached := gzipCache.entries[key]
	gzipCache.mu.Unlock()
	if !cached {
		t.Fatal("cold-cache INM did not compress to decide the serving variant")
	}
	defer gzipCache.evict(key)

	// Concurrent cold-cache requests all get the same bytes.
	var wg sync.WaitGroup
	results := make([][]byte, 16)
	oks := make([]bool, 16)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], oks[i] = gzippedStatic(path, info)
		}(i)
	}
	wg.Wait()
	for i := range results {
		if !oks[i] || len(results[i]) == 0 || string(results[i]) != string(results[0]) {
			t.Fatalf("concurrent gzippedStatic[%d] ok=%v len=%d", i, oks[i], len(results[i]))
		}
	}
}

// Round 7: a degraded reload (snapshot swapped) is labelled
// distinctly from a failed one (old snapshot still pooled).
func TestPoolReloadOutcome(t *testing.T) {
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if failed, degraded := poolReloadOutcome(nil, pool); failed || degraded {
		t.Fatalf("clean: failed=%v degraded=%v", failed, degraded)
	}
	if failed, degraded := poolReloadOutcome(
		fmt.Errorf("%w: b@example.com", drive.ErrPoolLoadDegraded), pool); failed || !degraded {
		t.Fatalf("degraded err: failed=%v degraded=%v", failed, degraded)
	}
	if failed, degraded := poolReloadOutcome(errors.New("boom"), pool); !failed || degraded {
		t.Fatalf("hard err: failed=%v degraded=%v", failed, degraded)
	}
	// Nil error but the pool is dirty (concurrent failed load):
	// degraded, matching DeleteAccount.
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json"),
		[]byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pool.Load(context.Background()); err == nil {
		t.Fatal("load of corrupt store succeeded")
	}
	if failed, degraded := poolReloadOutcome(nil, pool); failed || !degraded {
		t.Fatalf("dirty pool: failed=%v degraded=%v", failed, degraded)
	}
}

// Round 7: settings + credentials saves surface a degraded
// reload as pool_reload_degraded/warning, NOT pool_reload_failed.
func TestSettingsAndCredentialsDegradedSurfacing(t *testing.T) {
	resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// One good account, one degenerate record that makes every
	// reload degraded (snapshot swaps, that account fails).
	if err := pool.MutateTokens(func(data map[string]drive.TokenRecord) error {
		data["a@example.com"] = drive.TokenRecord{RefreshToken: "r"}
		data["b@example.com"] = drive.TokenRecord{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	type reloadResp struct {
		PoolReloadFailed   bool   `json:"pool_reload_failed"`
		PoolReloadDegraded bool   `json:"pool_reload_degraded"`
		Warning            string `json:"warning"`
	}
	check := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
		var resp reloadResp
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.PoolReloadFailed || !resp.PoolReloadDegraded || resp.Warning == "" {
			t.Fatalf("%s resp = %s, want degraded+warning, not failed", name, rec.Body.String())
		}
	}

	// Credentials rotation triggers the reload.
	body := `{"client_id":"cfg.apps.googleusercontent.com","client_secret":"s","redirect_uri":"https://example.com/cb","step_up_password":"` + testAdminPassword + `"}`
	req := httptest.NewRequest("POST", "/api/admin/oauth/credentials", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	UpdateOAuthCredentials(cfg, pool).ServeHTTP(rec, req)
	check("credentials", rec)

	// Settings client_id change triggers it too.
	body = `{"root_folder_id":"abc","account_storage_cap_gib":"13","admin_username":"admin","settings_version":"` +
		cfg.SettingsVersion() + `","client_id":"other.apps.googleusercontent.com"}`
	req = httptest.NewRequest("POST", "/api/admin/settings", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Step-Up-Password-B64",
		base64.StdEncoding.EncodeToString([]byte(testAdminPassword)))
	rec = httptest.NewRecorder()
	UpdateSettings(cfg, pool).ServeHTTP(rec, req)
	check("settings", rec)
}

// Round 7: health exposes reload_dirty/degraded to an
// authenticated caller (and folds it into status), never to an
// unauthenticated one.
func TestHealthReloadDirty(t *testing.T) {
	cfg := testConfig(t)
	pool := drive.NewPool(cfg)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.CredentialsDir(), "oauth_tokens.json"),
		[]byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pool.Load(context.Background()); err == nil {
		t.Fatal("load of corrupt store succeeded")
	}

	rec := httptest.NewRecorder()
	Health(cfg, pool).ServeHTTP(rec, httptest.NewRequest("GET", "/api/health", nil))
	if strings.Contains(rec.Body.String(), "reload_dirty") {
		t.Fatalf("unauthenticated health leaked reload state: %s", rec.Body.String())
	}

	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	Health(cfg, pool).ServeHTTP(rec, req)
	body := rec.Body.String()
	if !strings.Contains(body, `"reload_dirty":true`) ||
		!strings.Contains(body, `"pool_reload_degraded":false`) ||
		!strings.Contains(body, `"status":"degraded"`) {
		t.Fatalf("authenticated health = %s, want reload_dirty/degraded", body)
	}
}

// Round 7: the OAuth callback success page surfaces a degraded
// reload (visible warning + postMessage fields), like
// DeleteAccount's JSON; a clean success carries neither.
func TestOAuthCallbackDegradedWarningPage(t *testing.T) {
	rec := httptest.NewRecorder()
	renderOauthPageWithWarning(rec, true, "", poolReloadDegradedWarning)
	body := rec.Body.String()
	if !strings.Contains(body, `"pool_reload_degraded":true`) ||
		!strings.Contains(body, "reload was degraded") ||
		!strings.Contains(body, "Drive connected.") {
		t.Fatalf("degraded success page missing warning: %s", body)
	}

	rec = httptest.NewRecorder()
	renderOauthPage(rec, true, "")
	if strings.Contains(rec.Body.String(), "pool_reload_degraded") {
		t.Fatalf("clean success page carries degraded flag: %s", rec.Body.String())
	}
}

// Round 7 perf: audit writes cache dir/size/mode state but stay
// correct across external dir removal and rotation.
func TestAuditCacheDirRemovalAndRotation(t *testing.T) {
	cfg := strongTestConfig(t)
	auditLog(cfg, "test_event", "one")
	auditLog(cfg, "test_event", "two")
	data, err := os.ReadFile(auditPath(cfg))
	if err != nil || strings.Count(string(data), "\n") != 2 {
		t.Fatalf("audit lines err=%v data=%q", err, data)
	}
	// Credentials dir removed externally: the next line
	// recreates it instead of being dropped until restart.
	if err := os.RemoveAll(cfg.CredentialsDir()); err != nil {
		t.Fatal(err)
	}
	auditLog(cfg, "test_event", "three")
	data, err = os.ReadFile(auditPath(cfg))
	if err != nil || !strings.Contains(string(data), "three") {
		t.Fatalf("audit after dir removal err=%v data=%q", err, data)
	}

	old := auditMaxBytes
	auditMaxBytes = 300
	t.Cleanup(func() { auditMaxBytes = old })
	for i := 0; i < 10; i++ {
		auditLog(cfg, "test_event", strings.Repeat("x", 100))
	}
	if _, err := os.Stat(auditPath(cfg) + ".1"); err != nil {
		t.Fatalf("rotation did not happen: %v", err)
	}
	info, err := os.Stat(auditPath(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > auditMaxBytes+256 {
		t.Fatalf("audit.log size %d exceeds cap %d by more than one line",
			info.Size(), auditMaxBytes)
	}
}

// Round 7 perf: download buffer class adapts to read sizes —
// TLS-record reads stay in the small class, full-buffer reads
// grow, tiny reads shrink back.
func TestDownloadBufClassAdaptation(t *testing.T) {
	cases := []struct{ class, n, bufLen, want int }{
		{0, 16 << 10, 32 << 10, 0}, // TLS record in start class
		{0, 32 << 10, 32 << 10, 1}, // filled: grow
		{1, 64 << 10, 64 << 10, 2},
		{3, 256 << 10, 256 << 10, 3}, // capped
		{2, 16 << 10, 128 << 10, 1},  // quarter or less: shrink
		{1, 16 << 10, 64 << 10, 0},
		{0, 100, 32 << 10, 0},
		{2, 64 << 10, 128 << 10, 2}, // half: hold
	}
	for _, c := range cases {
		if got := nextDownloadBufClass(c.class, c.n, c.bufLen); got != c.want {
			t.Errorf("nextDownloadBufClass(%d,%d,%d) = %d, want %d",
				c.class, c.n, c.bufLen, got, c.want)
		}
	}
}
