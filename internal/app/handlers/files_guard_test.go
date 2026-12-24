package handlers

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/drive"
)

func TestParseRangeZeroByteFile(t *testing.T) {
	for _, header := range []string{"bytes=0-", "bytes=0-0", "bytes=-500"} {
		if _, present, invalid := parseRange(header, 0); present || !invalid {
			t.Fatalf("range %q on 0-byte file: present=%v invalid=%v, want 416", header, present, invalid)
		}
	}
	rng, present, invalid := parseRange("bytes=-500", 1000)
	if invalid || !present || rng.start != 500 || rng.end != 999 {
		t.Fatalf("suffix range = %+v present=%v invalid=%v", rng, present, invalid)
	}
}

func TestSanitizeNameStripsControlAndCaps(t *testing.T) {
	if got := sanitizeName("a\x00b\x1fc\x7fd.txt"); got != "abcd.txt" {
		t.Fatalf("sanitizeName = %q", got)
	}
	long := strings.Repeat("é", 300)
	if got := []rune(sanitizeName(long)); len(got) != maxNameRunes {
		t.Fatalf("capped length = %d runes, want %d", len(got), maxNameRunes)
	}
	if got := sanitizeName(baseName("C:\\tmp\\evil\x01name.txt")); got != "evilname.txt" {
		t.Fatalf("base+sanitize = %q", got)
	}
}

func TestRootIDGuards(t *testing.T) {
	cfg := testConfig(t) // root_folder_id = "abc"
	pool := drive.NewPool(cfg)
	cases := []struct {
		name    string
		handler http.Handler
		method  string
	}{
		{"delete root", DeleteFile(cfg, pool), "DELETE"},
		{"rename root", RenameMoveFile(cfg, pool), "PATCH"},
		{"download root", Download(cfg, pool), "GET"},
		{"ticket root", DownloadTicket(cfg), "POST"},
	}
	for _, c := range cases {
		req := httptest.NewRequest(c.method, "/api/files/abc", nil)
		req.SetPathValue("file_id", "abc")
		rec := httptest.NewRecorder()
		c.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: got %d (%s), want 403", c.name, rec.Code, rec.Body.String())
		}
	}
}

func TestAuditDetailTruncation(t *testing.T) {
	cfg := testConfig(t)
	auditLog(cfg, "login_failed", strings.Repeat("u", 5000)+"\nsecond line")
	entries := readAuditEntries(t, cfg)
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if n := len([]rune(entries[0].Detail)); n > auditMaxDetailRunes {
		t.Fatalf("detail = %d runes, cap %d", n, auditMaxDetailRunes)
	}
	if strings.Contains(entries[0].Detail, "\n") {
		t.Fatal("detail must not contain raw newlines")
	}
}

func TestCopyStagingEnsureAndLimit(t *testing.T) {
	var buf bytes.Buffer
	ensureErr := func(target int64) error {
		if target > 10 {
			return errReserveFailed
		}
		return nil
	}
	if _, err := copyStaging(&buf, strings.NewReader(strings.Repeat("x", 100)), 0, ensureErr, nil); !errors.Is(err, errReserveFailed) {
		t.Fatalf("ensure failure: err = %v, want errReserveFailed", err)
	}
	buf.Reset()
	if _, err := copyStaging(&buf, strings.NewReader(strings.Repeat("x", 100)), 10, nil, nil); !errors.Is(err, errExceeded) {
		t.Fatalf("limit: err = %v, want errExceeded", err)
	}
	if buf.Len() != 10 {
		t.Fatalf("staged %d bytes, want limit 10", buf.Len())
	}
}

func TestCopyIdleProgressTimeoutAndSuccess(t *testing.T) {
	// Stalled source: idle deadline fires.
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()
	var buf bytes.Buffer
	start := time.Now()
	if _, err := copyIdleProgress(&buf, pr, 50*time.Millisecond, nil); !errors.Is(err, errIdleTimeout) {
		t.Fatalf("stalled copy err = %v, want errIdleTimeout", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("idle timeout took too long")
	}
	// Steady source copies fully.
	buf.Reset()
	if n, err := copyIdleProgress(&buf, strings.NewReader("hello"), time.Second, nil); err != nil || n != 5 {
		t.Fatalf("copy n=%d err = %v", n, err)
	}
	if buf.String() != "hello" {
		t.Fatalf("copied %q", buf.String())
	}
}
