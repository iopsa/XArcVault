package drive

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"google.golang.org/api/googleapi"
)

// Round 35 medium: a quota probe stored MID-DELETE (usage
// already reflecting the freed bytes) must not be credited
// again -- credit applies only against the row snapshotted
// before the delete started; otherwise the caller
// invalidates and the fresh probe is exact.
func TestRound35CreditQuotaProbeMidDelete(t *testing.T) {
	p, _ := ownPool(t)
	email := "a@example.com"
	exp := time.Now().Add(time.Minute)
	p.quotaMu.Lock()
	if p.quota == nil {
		p.quota = map[string]quotaEntry{}
	}
	p.quotaRowSeqCounter++
	p.quota[email] = quotaEntry{
		val:     AccountQuota{Email: email, Limit: 1000, ActualLimit: 1000, Usage: 900, Free: 100, Health: HealthOK},
		expires: exp,
		rowSeq:  p.quotaRowSeqCounter,
	}
	p.quotaMu.Unlock()

	snap := p.SnapshotQuotaForDelete(email)
	if !snap.valid {
		t.Fatal("snapshot of usable row not valid")
	}

	// Probe lands mid-delete: Google usage already dropped
	// by the 120 deleted bytes (900 -> 780, free 220).
	p.quotaMu.Lock()
	gen := p.quotaGenSnapshotLocked(email)
	p.quotaMu.Unlock()
	p.storeQuotaGen(email, AccountQuota{
		Email: email, Limit: 1000, ActualLimit: 1000,
		Usage: 780, Free: 220, Health: HealthOK,
	}, gen)

	if p.CreditQuotaAfterDeleteSnapshot(email, 120, snap) {
		t.Fatal("credit against mid-delete probe row succeeded (double count)")
	}
	p.quotaMu.Lock()
	row := p.quota[email].val
	p.quotaMu.Unlock()
	if row.Free != 220 || row.Usage != 780 {
		t.Fatalf("row after refused credit: free=%d usage=%d, want 220/780",
			row.Free, row.Usage)
	}

	// Same-row credit still works: snapshot the current
	// row, credit against it.
	snap2 := p.SnapshotQuotaForDelete(email)
	if !p.CreditQuotaAfterDeleteSnapshot(email, 20, snap2) {
		t.Fatal("credit against snapshotted row failed")
	}
	p.quotaMu.Lock()
	row = p.quota[email].val
	p.quotaMu.Unlock()
	if row.Free != 240 || row.Usage != 760 {
		t.Fatalf("row after credit: free=%d usage=%d, want 240/760",
			row.Free, row.Usage)
	}

	// No row at delete start: a row appearing later was
	// probed mid-delete and must not be credited.
	empty := p.SnapshotQuotaForDelete("nobody@example.com")
	if empty.valid {
		t.Fatal("snapshot without row reported valid")
	}
	if p.CreditQuotaAfterDeleteSnapshot(email, 10, empty) {
		t.Fatal("credit with invalid snapshot succeeded")
	}
}

// Round 35 H2: HandleAuthError marks health error for a
// definitive 401 / auth-403 (not only invalid_grant), and
// leaves per-file permission refusals alone.
func TestRound35HandleAuthErrorMarks401(t *testing.T) {
	p, _ := ownPool(t)
	stamp := p.CaptureHealthStamp("a@example.com")

	p.HandleAuthError(stamp, &googleapi.Error{
		Code:    http.StatusForbidden,
		Message: "insufficient file permissions",
		Errors:  []googleapi.ErrorItem{{Reason: "insufficientFilePermissions"}},
	})
	if status, _ := p.AccountHealth("a@example.com"); status == HealthError {
		t.Fatal("per-file 403 marked health error")
	}

	p.HandleAuthError(stamp, &googleapi.Error{
		Code:    http.StatusUnauthorized,
		Message: "invalid credentials",
		Errors:  []googleapi.ErrorItem{{Reason: "authError"}},
	})
	if status, _ := p.AccountHealth("a@example.com"); status != HealthError {
		t.Fatalf("401 health = %q, want error", status)
	}

	if !IsAuthFailure(&googleapi.Error{Code: http.StatusUnauthorized}) {
		t.Fatal("401 not classified auth failure")
	}
	if IsAuthFailure(&googleapi.Error{
		Code:   http.StatusForbidden,
		Errors: []googleapi.ErrorItem{{Reason: "insufficientFilePermissions"}},
	}) {
		t.Fatal("insufficientFilePermissions classified auth failure")
	}
	if !IsAuthFailure(errors.New("oauth2: invalid_grant")) {
		t.Fatal("invalid_grant not classified auth failure")
	}
	if IsAuthFailure(&googleapi.Error{Code: http.StatusNotFound}) {
		t.Fatal("404 classified auth failure")
	}
}
