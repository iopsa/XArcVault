package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/drive"
)

// Round 18: the step-up bucket map had no cap (its opportunistic
// GC rescanned the whole map on every reserve past 4096 buckets
// and still grew without bound within the window). At the cap a
// new IP reclaims expired buckets via a throttled scan, then is
// denied without evicting a live bucket; existing IPs and
// emptied-bucket freeing keep working.
func TestStepUpLimiterBucketMapCap(t *testing.T) {
	l := &stepUpLimiter{hits: map[string][]time.Time{}, maxBuckets: 2}
	if _, ok := l.reserve("192.0.2.1"); !ok {
		t.Fatal("first bucket denied")
	}
	if _, ok := l.reserve("192.0.2.2"); !ok {
		t.Fatal("second bucket denied")
	}
	if _, ok := l.reserve("192.0.2.3"); ok {
		t.Error("new bucket admitted at the cap")
	}
	if len(l.hits) != 2 {
		t.Errorf("bucket map = %d entries, want cap 2", len(l.hits))
	}
	if _, ok := l.reserve("192.0.2.1"); !ok {
		t.Error("existing bucket denied at the cap")
	}

	// Expired buckets are reclaimed once the scan throttle lapses.
	old := time.Now().Add(-stepUpWindow - time.Minute)
	for k := range l.hits {
		l.hits[k] = []time.Time{old}
	}
	l.lastFullScan = time.Now()
	if _, ok := l.reserve("192.0.2.3"); ok {
		t.Error("new bucket admitted during the reclaim-scan throttle")
	}
	l.lastFullScan = time.Now().Add(-2 * stepUpFullScanInterval)
	if _, ok := l.reserve("192.0.2.3"); !ok {
		t.Error("new bucket denied after expired buckets should have been reclaimed")
	}
	if len(l.hits) != 1 {
		t.Errorf("bucket map = %d entries, want 1 after reclaim", len(l.hits))
	}

	// Releasing the last slot deletes the bucket at once.
	slot, ok := l.reserve("192.0.2.4")
	if !ok {
		t.Fatal("second bucket denied after reclaim")
	}
	l.release("192.0.2.4", slot)
	if _, exists := l.hits["192.0.2.4"]; exists {
		t.Error("emptied bucket lingered in the map")
	}
}

// trickleResult is one stalled/trickling POST's outcome.
type trickleResult struct {
	status  int
	body    string
	elapsed time.Duration
}

// postTrickle POSTs first bytes, then either stalls (every<=0)
// or writes one more byte every interval, until the server
// answers. The pipe is closed once the response arrives.
func postTrickle(t *testing.T, url, contentType string, first []byte, every time.Duration) trickleResult {
	t.Helper()
	pr, pw := io.Pipe()
	stop := make(chan struct{})
	go func() {
		if _, err := pw.Write(first); err != nil {
			return
		}
		if every <= 0 {
			<-stop
			return
		}
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if _, err := pw.Write([]byte("x")); err != nil {
					return
				}
			}
		}
	}()
	req, err := http.NewRequest(http.MethodPost, url, pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	client := &http.Client{Timeout: 10 * time.Second}
	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	close(stop)
	_ = pw.Close()
	if err != nil {
		t.Fatalf("trickling POST failed instead of being answered: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return trickleResult{status: resp.StatusCode, body: string(body), elapsed: elapsed}
}

// Round 18: small-body routes read under a total deadline. A
// login/settings-style JSON body that stalls mid-object is
// refused at the deadline instead of holding the handler (and
// its limiter slot) indefinitely; a prompt body still parses.
func TestParseTextBodyReadDeadline(t *testing.T) {
	old := smallBodyReadTimeout
	smallBodyReadTimeout = 250 * time.Millisecond
	t.Cleanup(func() { smallBodyReadTimeout = old })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := parseTextBody(nil, w, r)
		if ok {
			writeJSON(w, http.StatusOK, body)
		}
	}))
	defer srv.Close()

	res := postTrickle(t, srv.URL, "application/json", []byte(`{"username":"a`), 0)
	if res.status != http.StatusBadRequest {
		t.Errorf("stalled body status = %d (%s), want 400", res.status, res.body)
	}
	if res.elapsed > 5*time.Second {
		t.Errorf("stalled body answered after %v, want near the 250ms deadline", res.elapsed)
	}

	resp, err := http.Post(srv.URL, "application/json",
		strings.NewReader(`{"username":"admin"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "admin") {
		t.Errorf("prompt body = %d %s, want 200 with the field", resp.StatusCode, body)
	}
}

// Round 18: backup import reads under idle + total deadlines. A
// stalled import is refused at the idle deadline; a byte trickle
// that keeps resetting idle still ends at the total deadline
// (pinned on the shared reader); a prompt import body still
// reaches validation (here: refused as invalid JSON, not as a
// read failure).
func TestBackupImportReadDeadlines(t *testing.T) {
	oldIdle, oldTotal := backupImportIdleTimeout, backupImportTotalTimeout
	backupImportIdleTimeout = 250 * time.Millisecond
	backupImportTotalTimeout = 5 * time.Second
	t.Cleanup(func() {
		backupImportIdleTimeout, backupImportTotalTimeout = oldIdle, oldTotal
	})

	cfg := strongTestConfig(t)
	srv := httptest.NewServer(ImportBackup(cfg, drive.NewPool(cfg)))
	defer srv.Close()

	res := postTrickle(t, srv.URL, "application/json", []byte(`{"version":1`), 0)
	if res.status != http.StatusBadRequest ||
		!strings.Contains(res.body, "too large or unreadable") {
		t.Errorf("stalled import = %d %s, want 400 unreadable", res.status, res.body)
	}
	if res.elapsed > 5*time.Second {
		t.Errorf("stalled import answered after %v, want near the 250ms idle deadline", res.elapsed)
	}

	resp, err := http.Post(srv.URL, "application/json", strings.NewReader(`not json`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(string(body), "not valid JSON") {
		t.Errorf("prompt import = %d %s, want 400 invalid JSON", resp.StatusCode, body)
	}

	// Total deadline beats a progress trickle: bytes every 40ms
	// keep resetting a 2s idle deadline, but the 300ms total
	// still ends the read with errBodyReadTimeout.
	helper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := readBodyWithDeadlines(w, r, 1<<20, 2*time.Second, 300*time.Millisecond)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))
	defer helper.Close()
	res = postTrickle(t, helper.URL, "application/json", []byte("x"), 40*time.Millisecond)
	if res.status != http.StatusBadRequest ||
		!strings.Contains(res.body, errBodyReadTimeout.Error()) {
		t.Errorf("trickling body = %d %s, want 400 %q", res.status, res.body, errBodyReadTimeout)
	}
	if res.elapsed > 5*time.Second {
		t.Errorf("trickling body answered after %v, want near the 300ms total deadline", res.elapsed)
	}
}
