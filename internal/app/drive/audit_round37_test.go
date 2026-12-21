package drive

import (
	"strings"
	"testing"
	"time"
)

// Round 37 low: crediting freed bytes beyond the snapshot
// row's Usage must clamp to Usage, not inflate Free.
func TestRound37CreditQuotaClampToUsage(t *testing.T) {
	p, _ := ownPool(t)
	email := "a@example.com"
	p.quotaMu.Lock()
	if p.quota == nil {
		p.quota = map[string]quotaEntry{}
	}
	p.quota[email] = quotaEntry{
		val:     AccountQuota{Email: email, Limit: 1000, ActualLimit: 1000, Usage: 100, Free: 900, Health: HealthOK},
		expires: time.Now().Add(time.Minute),
	}
	p.quotaMu.Unlock()

	snap := p.SnapshotQuotaForDelete(email)
	if !p.CreditQuotaAfterDeleteSnapshot(email, 500, snap) {
		t.Fatal("credit against usable cached row failed")
	}
	p.quotaMu.Lock()
	row := p.quota[email].val
	p.quotaMu.Unlock()
	if row.Usage != 0 || row.Free != 1000 {
		t.Fatalf("after over-credit: usage=%d free=%d, want 0/1000 (clamped to Usage)",
			row.Usage, row.Free)
	}
}

// Round 37 low: safeKeyForLog never carries the raw
// email/filename, only a keyed ref (round 39: no length).
func TestRound37SafeKeyForLogRedacted(t *testing.T) {
	for _, raw := range []string{"user@example.com", "secret name.pdf", "a\nb@example.com"} {
		got := safeKeyForLog(raw)
		if strings.Contains(got, raw) || strings.Contains(got, "\n") ||
			!strings.HasPrefix(got, "ref:") || strings.Contains(got, "chars total") {
			t.Fatalf("safeKeyForLog(%q)=%q leaks or malformed", raw, got)
		}
	}
}
