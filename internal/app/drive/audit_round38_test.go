package drive

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"
	"time"

	"google.golang.org/api/googleapi"
)

// Round 38 low: logRef is a keyed 64-bit ref, stable
// within the run, never carrying the raw value; logErr
// renders errors as status/reason/type only so upstream
// or filesystem error text (emails, ids, credential
// paths) cannot reach the log through callers.
func TestRound38LogRedaction(t *testing.T) {
	for _, raw := range []string{"user@example.com", "some-drive-id-123", "secret name.pdf"} {
		ref := LogRef(raw)
		if strings.Contains(ref, raw) || !strings.HasPrefix(ref, "ref:") ||
			len(ref) != len("ref:")+16 {
			t.Fatalf("LogRef(%q)=%q, want ref:+16 hex", raw, ref)
		}
		if LogRef(raw) != ref || logRef(raw) != ref {
			t.Fatal("LogRef not stable within run")
		}
	}
	if LogRef("") != "ref:-" {
		t.Fatal("empty LogRef malformed")
	}

	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	secretErr := &googleapi.Error{Code: 403,
		Message: "user@example.com /home/x/credentials/sa.json some-drive-id",
		Errors:  []googleapi.ErrorItem{{Reason: "quotaExceeded"}}}
	logErr("Failed for "+logRef("user@example.com")+":", secretErr)
	logErr("scan failed:", errors.New("open /home/x/credentials: permission denied"))
	out := buf.String()
	for _, leak := range []string{"user@example.com", "credentials", "some-drive-id"} {
		if strings.Contains(out, leak) {
			t.Fatalf("log output leaks %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, "status 403 quotaExceeded") {
		t.Fatalf("log output %q, want status/reason", out)
	}

	// Degraded-load partial strings carry refs only, and
	// errStatusForLog never renders them raw.
	degraded := fmt.Errorf("%w: OAuth account %s failed to build a client",
		ErrPoolLoadDegraded, LogRef("user@example.com"))
	if got := errStatusForLog(degraded); got != "pool load degraded" {
		t.Fatalf("errStatusForLog(degraded)=%q", got)
	}
	if strings.Contains(degraded.Error(), "user@example.com") {
		t.Fatal("partial string carries raw email")
	}
}

// Round 38 low: quota credit Free addition is
// overflow-safe on an unlimited row.
func TestRound38CreditQuotaOverflowClamp(t *testing.T) {
	p, _ := ownPool(t)
	email := "a@example.com"
	p.quotaMu.Lock()
	if p.quota == nil {
		p.quota = map[string]quotaEntry{}
	}
	p.quota[email] = quotaEntry{
		val: AccountQuota{Email: email, Limit: 0, ActualLimit: 0,
			Usage: 100, Free: (1<<63 - 1) - 10, Health: HealthOK},
		expires: time.Now().Add(time.Minute),
	}
	p.quotaMu.Unlock()

	snap := p.SnapshotQuotaForDelete(email)
	if !p.CreditQuotaAfterDeleteSnapshot(email, 100, snap) {
		t.Fatal("credit failed")
	}
	p.quotaMu.Lock()
	row := p.quota[email].val
	p.quotaMu.Unlock()
	if row.Free != 1<<63-1 || row.Usage != 0 {
		t.Fatalf("after credit free=%d usage=%d, want MaxInt64/0",
			row.Free, row.Usage)
	}
}
